//! Exercise the real HTTP, delta, local publication, and durable sync paths together.
//! The fixture only speaks Graph over loopback and uses no environment credentials.
use super::{storage_usage, Drive, QuotaUsage, Sync as OneDriveSync};
use cloudsync_base::storage_config::Config;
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
    deleted_observation_requests: Option<Vec<(Method,String,Option<String>)>>,
    fail_page: bool,
    expire: bool,
    nested_resync: bool,
    upload_differences: bool,
    reject_write: bool,
    deny_metadata_id: Option<String>,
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
        if let Some(log)=self.deleted_observation_requests.as_mut(){log.push((method.clone(),path.to_owned(),uri.query().map(str::to_owned)));}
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
        if method==Method::GET&&self.deny_metadata_id.as_deref()==Some(id){
            return Status::FORBIDDEN.into_response();
        }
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
                    if let Some(prev) = self
                        .changes
                        .iter_mut()
                        .rev()
                        .find(|c| c["id"] == id && c["deleted"].is_null())
                    {
                        *prev = updated.clone();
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
        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let config = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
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
fn personal_deleted_facet_observation_requires_exact_known_id_parent_and_owner()->Result<()>{
 use cloudsync_base::remote_recycle::NativeDeletionObservation;
 let f=Fixture::new("personal")?;
 {
  let mut g=f.remote();
  g.folder("root","workspace_a","A");g.folder("root","workspace_b","B");
  g.folder("workspace_a","parent_a","folder");
  for (parent,id,bytes) in [("parent_a","deleted_a",b"one"),("workspace_b","deleted_b",b"two")]{
   g.put_in(parent,id,"same.txt",bytes);
   g.files.get_mut(id).unwrap().0["deleted"]=json!({"state":"deleted"});
  }
 }
 let mut cfg=f.config.clone();cfg.options.insert("root".into(),"A".into());
 let adapter=Drive::open(&cfg)?;
 f.remote().deleted_observation_requests=Some(Vec::new());
 let version=|id:&str|f.remote().files[id].0["eTag"].as_str().unwrap().to_owned();
 let obs=adapter.observe_native_deleted_member("deleted_a",&version("deleted_a"),"parent_a")?;
 assert_eq!(obs.observation,NativeDeletionObservation::DeletedFacetOnly);
 assert_eq!(obs.first_explicit_trash_id,None);assert_eq!(obs.stored_bytes,Some(3));
 assert_eq!(obs.chain.iter().map(|v|v.object_id.as_str()).collect::<Vec<_>>(),["workspace_a","parent_a","deleted_a"]);
 assert!(obs.chain[2].deleted_or_trashed&&obs.chain[2].explicitly_trashed.is_none());
 assert!(adapter.observe_native_deleted_member("deleted_b",&version("deleted_b"),"workspace_b").is_err());
 assert!(adapter.observe_native_deleted_member("deleted_a","stale","parent_a").is_err());
 assert!(adapter.observe_native_deleted_member("deleted_a",&version("deleted_a"),"workspace_b").is_err());
 assert!(adapter.observe_native_deleted_member("missing","tag","parent_a").is_err());
 {let mut g=f.remote();g.files.get_mut("parent_a").unwrap().0["deleted"]=json!({"state":"deleted"});}
 assert!(adapter.observe_native_deleted_member("deleted_a",&version("deleted_a"),"parent_a").is_err());
 {let mut g=f.remote();g.files.get_mut("parent_a").unwrap().0.as_object_mut().unwrap().remove("deleted");g.files.get_mut("deleted_a").unwrap().0["parentReference"]["driveId"]=json!("foreign-drive");}
 assert!(adapter.observe_native_deleted_member("deleted_a",&version("deleted_a"),"parent_a").is_err());
 {let mut g=f.remote();g.files.get_mut("deleted_a").unwrap().0["parentReference"]["driveId"]=json!("drive");g.account="business";}
 assert!(adapter.observe_native_deleted_member("deleted_a",&version("deleted_a"),"parent_a").is_err());
 let graph=f.remote();assert_eq!(graph.files["deleted_a"].1,b"one");assert_eq!(graph.files["deleted_b"].1,b"two");
 assert_eq!(graph.downloads,0);assert_eq!(graph.delete_requests,0);
 let log=graph.deleted_observation_requests.as_ref().unwrap();
 assert!(log.iter().all(|(method,path,query)|*method==Method::GET&&(path=="/v1.0/me/drive"||(path.starts_with(ITEMS)&&query.as_deref()==Some("includeDeletedItems=true")))));
 Ok(())
}

#[cfg(windows)]
#[test]
fn occupied_leaf_defers_without_false_delete_and_healthy_upload_continues() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new("personal")?;
    f.remote().put("busy", "busy.bin", b"original");
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(f.root.join("busy.bin"))?;
    fs::write(f.root.join("healthy.bin"), b"healthy new bytes")?;
    let pending = sync.sync_once().expect_err("the occupied leaf must remain pending");
    assert!(cloudsync_base::upload_source::is_deferred(pending.as_ref()));
    {
        let graph = f.remote();
        assert_eq!(graph.files["busy"].1, b"original");
        assert_eq!(graph.delete_requests, 0);
        let healthy = graph.child("root", "healthy.bin").expect("healthy upload completes while busy leaf is deferred");
        assert_eq!(graph.files[healthy["id"].as_str().unwrap()].1, b"healthy new bytes");
    }
    drop(lock);
    sync.sync_once()?;
    assert_eq!(f.remote().files["busy"].1, b"original");
    assert_eq!(fs::read(f.root.join("busy.bin"))?, b"original");
    Ok(())
}

#[test]
fn transformed_graph_upload_roundtrips_exact_wire_bytes_without_source_copy() -> Result<()> {
    use wps365_sdk::transform::{CompressModeV2, TransformConfigV2, TransformV2};
    let mut f = Fixture::new("personal")?;
    f.config.options.insert("transform_compress".into(), "gzip".into());
    f.config.options.insert("transform_encrypt".into(), "true".into());
    f.config.options.insert("transform_crypt_password".into(), "synthetic-graph-password".into());
    let payload = b"synthetic payload for native Graph transform".repeat(10_000);
    fs::write(f.root.join("payload.txt"), &payload)?;
    f.open(true)?.sync_once()?;
    let wire = {
        let graph = f.remote();
        let item = graph.child("root", "payload.txt").expect("transformed object");
        graph.files[item["id"].as_str().unwrap()].1.clone()
    };
    assert!(wire.starts_with(wps365_sdk::transform::CRYPT_MAGIC));
    assert!(wire.len() < payload.len());
    let tx = TransformV2::new(TransformConfigV2 { encrypt:true, compress:CompressModeV2::Gzip,
        crypt_password:"synthetic-graph-password".into(), ..TransformConfigV2::default() })?;
    assert_eq!(tx.decode_bytes(&wire)?, payload);
    assert_eq!(fs::read(f.root.join("payload.txt"))?, payload);
    Ok(())
}

fn noise(len: usize, seed: u8) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new_keyed(&[seed; 32]).finalize_xof().fill(&mut bytes);
    bytes
}

fn processed(f: &mut Fixture) -> Result<wps365_sdk::transform::TransformV2> {
    use wps365_sdk::transform::{CompressModeV2, TransformConfigV2, TransformV2};
    for (key, value) in [
        ("transform_compress", "gzip"), ("transform_encrypt", "true"), ("transform_crypt_password", "synthetic-graph-password"),
    ] {
        f.config.options.insert(key.into(), value.into());
    }
    TransformV2::new(TransformConfigV2 { encrypt: true, compress: CompressModeV2::Gzip,
        crypt_password: "synthetic-graph-password".into(), ..TransformConfigV2::default() })
}

/// A changed key stops the workspace before anything is transferred.
#[test]
fn a_changed_encryption_key_is_refused_before_any_transfer() -> Result<()> {
    use cloudsync_base::content_key_check::is_mismatch;
    let mut f = Fixture::new("personal")?;
    let codec = processed(&mut f)?;
    let right = f.config.clone();
    fs::write(f.root.join("edited.txt"), b"first version ".repeat(2000))?;
    fs::write(f.root.join("kept.txt"), b"kept ".repeat(2000))?;
    f.open(true)?.sync_once()?;
    fs::write(f.root.join("edited.txt"), b"second version, longer ".repeat(2000))?;
    fs::write(f.root.join("new.txt"), b"new ".repeat(2000))?;
    for recorded in [true, false] {
        if !recorded {
            // The state after an upgrade: encrypted files, but no record.
            let db = rusqlite::Connection::open(f.state.join("state.db"))?;
            db.execute_batch("DROP TABLE content_key; DELETE FROM schema_versions WHERE module='content_key'")?;
        }
        let before = f.remote().files.clone();
        for (option, value) in [
            ("transform_crypt_password", "another-password"),
            ("transform_crypt_password2", "another-salt"),
            ("removed", ""),
        ] {
            if option == "removed" {
                f.config.options.retain(|key, _| !key.starts_with("transform_"));
            } else {
                f.config.options.insert(option.into(), value.into());
            }
            // Continuous synchronization ends as well, instead of retrying.
            let error = f.open(false)?.run(false, 1).expect_err(option);
            assert!(is_mismatch(&error), "{option}, recorded {recorded}: {error:#}");
            assert!(f.remote().files == before, "{option}, recorded {recorded}: the service changed");
            f.config = right.clone();
        }
    }
    f.open(false)?.run(true, 1)?;
    for (name, text) in [("edited.txt", &b"second version, longer "[..]), ("new.txt", b"new "), ("kept.txt", b"kept ")] {
        let graph = f.remote();
        let item = graph.child("root", name).expect(name);
        assert_eq!(codec.decode_bytes(&graph.files[item["id"].as_str().unwrap()].1)?, text.repeat(2000));
    }
    f.config.options.insert("transform_crypt_password".into(), "another-password".into());
    let mut sync = f.open(false)?;
    sync.accept_encryption_key();
    sync.run(true, 1)?;
    Ok(())
}

/// The limit leaves room for the decoded file and nothing else: not for the
/// stored bytes, not for a second decoded copy.
#[cfg(debug_assertions)]
#[test]
fn a_processed_download_writes_the_file_only_once() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    let mut f = Fixture::new("personal")?;
    let codec = processed(&mut f)?;
    let payload = noise(700_000, 1);
    f.remote().put("a", "report.bin", &codec.encode_bytes(&payload)?);
    let disk = arm(f._tmp.path(), Fault::Full(payload.len() as u64));
    f.open(true)?.sync_once()?;
    assert_eq!(disk.hits(), 0);
    assert!(fs::read(f.root.join("report.bin"))? == payload);
    Ok(())
}

/// Without any setting the header of a compressed file still counts.
#[cfg(debug_assertions)]
#[test]
fn a_compressed_download_without_settings_writes_the_file_only_once() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    use wps365_sdk::transform::{CompressModeV2, TransformConfigV2, TransformV2};
    let f = Fixture::new("personal")?;
    let codec = TransformV2::new(TransformConfigV2 { compress: CompressModeV2::Zstd, ..TransformConfigV2::default() })?;
    let payload = noise(300_000, 2).repeat(2);
    f.remote().put("a", "report.bin", &codec.encode_bytes(&payload)?);
    let _disk = arm(f._tmp.path(), Fault::Full(payload.len() as u64));
    f.open(true)?.sync_once()?;
    assert!(fs::read(f.root.join("report.bin"))? == payload);
    Ok(())
}

#[cfg(debug_assertions)]
#[test]
fn a_disk_fault_keeps_the_old_file_and_a_retry_succeeds() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    for with_processor in [false, true] {
        let mut f = Fixture::new("personal")?;
        let codec = processed(&mut f)?;
        if !with_processor {
            f.config.options.retain(|key, _| !key.starts_with("transform_"));
        }
        let stored = |bytes: &[u8]| if with_processor { codec.encode_bytes(bytes) } else { Ok(bytes.to_vec()) };
        let mut old = noise(600_000, 3);
        f.remote().put("a", "report.bin", &stored(&old)?);
        let mut sync = f.open(true)?;
        sync.sync_once()?;
        for (seed, fault) in [(4, Fault::Full(200_000)), (5, Fault::NoProgress), (6, Fault::Sync)] {
            let new = noise(600_000, seed);
            f.remote().put("a", "report.bin", &stored(&new)?);
            f.remote().put(&format!("new{seed}"), &format!("new {seed}.bin"), &stored(&new)?);
            let disk = arm(f._tmp.path(), fault);
            let error = sync.sync_once().expect_err("a disk fault must be reported");
            assert!(disk.hits() > 0, "{fault:?} {error:#}");
            assert!(fs::read(f.root.join("report.bin"))? == old, "{fault:?} damaged the old file");
            assert!(!f.root.join(format!("new {seed}.bin")).exists(), "{fault:?} left a partial file");
            drop(disk);
            sync.sync_once()?;
            assert!(fs::read(f.root.join("report.bin"))? == new);
            assert!(fs::read(f.root.join(format!("new {seed}.bin")))? == new);
            old = new;
        }
        let new = noise(600_000, 7);
        f.remote().put("a", "report.bin", &stored(&new)?);
        let disk = arm(f._tmp.path(), Fault::Short);
        sync.sync_once()?;
        assert!(disk.hits() > 2);
        assert!(fs::read(f.root.join("report.bin"))? == new, "short writes lost data");
    }
    Ok(())
}

/// A change of the same size that could not be stored locally is still missing.
/// A later local edit must meet it as a conflict and never replace it.
#[cfg(debug_assertions)]
#[test]
fn a_same_size_change_that_failed_locally_is_not_taken_as_received() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    // None: on Windows another program holds the file open.
    for fault in [Some(Fault::Full(0)), Some(Fault::Sync), None] {
        if fault.is_none() && !cfg!(windows) { continue; }
        for edited in [false, true] {
            let f = Fixture::new("personal")?;
            let local = f.root.join("note.txt");
            f.remote().put("a", "note.txt", b"old!");
            let mut sync = f.open(true)?;
            sync.sync_once()?;
            f.remote().put("a", "note.txt", b"new!");
            {
                #[cfg(windows)]
                let _held = fault.is_none().then(|| cloudsync_transfer_io::fault::hold_open(&local)).transpose()?;
                let disk = fault.map(|fault| arm(f._tmp.path(), fault));
                let failed = sync.sync_once();
                assert!(failed.is_err(), "{fault:?} must be reported");
                assert!(disk.is_none_or(|disk| disk.hits() > 0), "{fault:?} did not happen: {failed:?}");
                assert_eq!(fs::read(&local)?, b"old!");
            }
            if !edited {
                sync.sync_once()?;
                assert_eq!(fs::read(&local)?, b"new!", "{fault:?}");
                continue;
            }
            fs::write(&local, b"mine, edited after the failure")?;
            sync.sync_once()?;
            let names: Vec<_> = fs::read_dir(&f.root)?.collect::<std::io::Result<_>>()?;
            let kept = |bytes: &[u8]| names.iter().any(|e| e.path().is_file() && fs::read(e.path()).is_ok_and(|b| b == bytes));
            assert!(kept(b"new!"), "{fault:?}: the remote change was lost");
            assert!(kept(b"mine, edited after the failure"), "{fault:?}: the local edit was lost");
        }
    }
    Ok(())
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
fn store_primitives_and_connection_probe_use_the_bound_drive() -> Result<()> {
    let mut f = Fixture::new("business")?;
    f.config.options.insert("drive_id".into(), "drive".into());
    let drive = super::Drive::open(&f.config)?;
    drive.store_publish_parts("a.txt", &[bytes::Bytes::from_static(b"first")])?;
    assert_eq!(drive.store_read("a.txt", 0, 5)?, b"first");
    drive.store_publish_parts("a.txt", &[bytes::Bytes::from_static(b"second")])?;
    drive.connection_test(true)?;
    assert_eq!(drive.store_list("")?, [("a.txt".to_string(), false)]);
    assert_eq!(drive.store_read("a.txt", 0, 6)?, b"second");
    drive.store_delete("a.txt", false)?;
    assert!(drive.store_stat("a.txt")?.is_none());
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
    let index = f.state.join(super::SQLITE_INDEX_NAME);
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

// ---------------------------------------------------------------------------
// Shared Windows CSAE v1 loopback event pipe & Win32 review signal harness.
// Used by both OneDrive and Google Drive interactive Review wire tests.
// ---------------------------------------------------------------------------
#[cfg(windows)]
pub(crate) mod test_pipe {
    use cloudsync_base::sync_protocol::{self, decode_header, EventKind, EVENT_HEADER_LEN};
    use anyhow::{ensure, Context, Result};
    use serde_json::Value;
    use std::{
        collections::VecDeque,
        sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
        time::{Duration, Instant},
    };
    use tokio::{io::AsyncReadExt, net::windows::named_pipe::ServerOptions};

    struct Queue {
        frames: Mutex<VecDeque<(EventKind, Value)>>,
        cv: Condvar,
    }

    struct GlobalPipe {
        lock: Mutex<()>,
        queue: Arc<Queue>,
    }

    static GLOBAL_PIPE: OnceLock<GlobalPipe> = OnceLock::new();

    pub(crate) struct PipeSession {
        _guard: MutexGuard<'static, ()>,
        queue: Arc<Queue>,
    }

    pub(crate) fn acquire() -> PipeSession {
        let pipe = GLOBAL_PIPE.get_or_init(|| {
            let queue = Arc::new(Queue {
                frames: Mutex::new(VecDeque::new()),
                cv: Condvar::new(),
            });
            let pipe_name = format!(
                r"\\.\pipe\cloudsync-review-test-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            );
            let server_name = pipe_name.clone();
            let q = queue.clone();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
            let rt = cloudsync_transfer_io::runtime().expect("shared tokio runtime");
            rt.spawn(async move {
                let mut server = ServerOptions::new()
                    .first_pipe_instance(true)
                    .create(&server_name)
                    .expect("create review test pipe");
                let _ = ready_tx.send(());
                server.connect().await.expect("accept review test pipe");
                let mut hdr = [0u8; EVENT_HEADER_LEN];
                loop {
                    if server.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let header = decode_header(&hdr).expect("valid CSAE header");
                    let mut body = vec![0u8; header.length];
                    if server.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let val: Value = serde_json::from_slice(&body).expect("valid CSAE json");
                    let mut frames = q.frames.lock().unwrap();
                    frames.push_back((header.kind, val));
                    q.cv.notify_all();
                }
            });
            ready_rx.recv().expect("review test pipe ready");
            sync_protocol::init_event_pipe(&pipe_name).expect("init review test pipe");
            GlobalPipe {
                lock: Mutex::new(()),
                queue,
            }
        });
        let guard = pipe.lock.lock().unwrap_or_else(|e| e.into_inner());
        pipe.queue.frames.lock().unwrap().clear();
        PipeSession {
            _guard: guard,
            queue: pipe.queue.clone(),
        }
    }

    impl PipeSession {
        pub(crate) fn clear(&self) {
            self.queue.frames.lock().unwrap().clear();
        }

        pub(crate) fn wait_notice(&self, notice_kind: &str, timeout: Duration) -> Result<Value> {
            let deadline = Instant::now() + timeout;
            let mut frames = self.queue.frames.lock().unwrap();
            loop {
                if let Some(pos) = frames.iter().position(|(k, v)| {
                    *k == EventKind::ProviderNotice && v["code"] == notice_kind
                }) {
                    let (_, val) = frames.remove(pos).unwrap();
                    return Ok(val["payload"].clone());
                }
                let now = Instant::now();
                ensure!(
                    now < deadline,
                    "timed out waiting for provider notice {notice_kind}"
                );
                let (next, _) = self.queue.cv.wait_timeout(frames, deadline - now).unwrap();
                frames = next;
            }
        }
    }

    pub(crate) fn signal_event(action: &str, id: &str) -> Result<()> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
        let name = format!(r"Local\CloudSync-{action}-{id}");
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
        ensure!(!handle.is_null(), "open review event {name} failed");
        let _owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        let ok = unsafe { SetEvent(handle) };
        ensure!(ok != 0, "SetEvent failed for {name}");
        Ok(())
    }

    pub(crate) fn signal_selection(apply_id: &str, choices: &[u8]) -> Result<()> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Memory::{
            MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_WRITE,
        };
        let name = format!(r"Local\CloudSync-Selection-{apply_id}");
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe { OpenFileMappingW(FILE_MAP_WRITE, 0, wide.as_ptr()) };
        ensure!(!handle.is_null(), "open selection mapping {name} failed");
        let _owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        unsafe {
            let view = MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, choices.len());
            ensure!(!view.Value.is_null(), "MapViewOfFile failed");
            std::ptr::copy_nonoverlapping(choices.as_ptr(), view.Value.cast::<u8>(), choices.len());
            UnmapViewOfFile(view);
        }
        signal_event("Apply", apply_id).context("signal Apply event")
    }

    pub(crate) fn signal_local_retained(apply_id: &str, choices: &[u8]) -> Result<()> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Memory::{
            MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_WRITE,
        };
        let name = format!(r"Local\CloudSync-LocalRetained-Selection-{apply_id}");
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe { OpenFileMappingW(FILE_MAP_WRITE, 0, wide.as_ptr()) };
        ensure!(!handle.is_null(), "open local retained mapping {name} failed");
        let _owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        unsafe {
            let view = MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, choices.len());
            ensure!(!view.Value.is_null(), "MapViewOfFile failed");
            std::ptr::copy_nonoverlapping(choices.as_ptr(), view.Value.cast::<u8>(), choices.len());
            UnmapViewOfFile(view);
        }
        signal_event("LocalRetained-Apply", apply_id).context("signal LocalRetained-Apply event")
    }
}

// ---------------------------------------------------------------------------
// Acceptance tests for OneDrive multi-page delta, cursor preservation,
// same-name replacement, 403 permission denial, parallel Range download
// (overlapping 206 + 200 fallback), and interactive conflict/missing review.
// ---------------------------------------------------------------------------

#[test]
fn multipage_delta_pagination_cross_page_hierarchy_and_failed_page_safety() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let tmp = tempfile::tempdir()?;
    let root_dir = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir(&root_dir)?;
    fs::create_dir(&state_dir)?;

    let step = Arc::new(Mutex::new(0usize));
    let fail_page3 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let polls = Arc::new(Mutex::new(Vec::<String>::new()));

    let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
    let origin = format!("http://{}", socket.local_addr()?);
    let origin_ref = origin.clone();

    let v1_bytes = b"version-one";
    let v2_bytes = b"version-two-wins";
    let child_bytes = b"child-inside-folder";

    let router = Router::new().fallback({
        let step = step.clone();
        let fail_page3 = fail_page3.clone();
        let polls = polls.clone();
        let origin = origin_ref.clone();
        move |method: Method, uri: Uri, headers: HeaderMap| {
            let step = step.clone();
            let fail_page3 = fail_page3.clone();
            let polls = polls.clone();
            let origin = origin.clone();
            async move {
                let path = uri.path();
                let query = uri.query().unwrap_or("");
                if path.starts_with("/cdn/") {
                    assert!(!headers.contains_key("authorization"));
                    return match path {
                        "/cdn/f1" => {
                            let s = *step.lock().unwrap();
                            if s == 0 {
                                v1_bytes.as_slice().into_response()
                            } else {
                                v2_bytes.as_slice().into_response()
                            }
                        }
                        "/cdn/c1" => child_bytes.as_slice().into_response(),
                        _ => Status::NOT_FOUND.into_response(),
                    };
                }
                if path == "/v1.0/me/drive" {
                    return Json(json!({"id":"drive","driveType":"personal"})).into_response();
                }
                if path == "/v1.0/drives/drive/root" {
                    return Json(root()).into_response();
                }
                if path == "/v1.0/drives/drive/items/f1" {
                    let s = *step.lock().unwrap();
                    let (bytes, tag) = if s == 0 {
                        (v1_bytes.as_slice(), "\"e1\"")
                    } else {
                        (v2_bytes.as_slice(), "\"e2\"")
                    };
                    return Json(json!({
                        "id":"f1","name":"a.txt","parentReference":{"id":"root","driveId":"drive"},
                        "eTag":tag,"file":{"hashes":super::hashes::compute_all(bytes)},"size":bytes.len(),
                        "lastModifiedDateTime":WHEN
                    })).into_response();
                }
                if path == "/v1.0/drives/drive/items/c1" {
                    return Json(json!({
                        "id":"c1","name":"child.txt","parentReference":{"id":"d1","driveId":"drive"},
                        "eTag":"\"c1\"","file":{"hashes":super::hashes::compute_all(child_bytes)},"size":child_bytes.len(),
                        "lastModifiedDateTime":WHEN
                    })).into_response();
                }
                if path.ends_with("/content") {
                    let id = path.trim_start_matches(ITEMS).trim_end_matches("/content");
                    return (Status::FOUND, [("location", format!("{origin}/cdn/{id}"))]).into_response();
                }
                assert_eq!(method, Method::GET);
                assert_eq!(path, DELTA);
                polls.lock().unwrap().push(query.to_owned());
                let base = format!("{origin}{DELTA}");
                let s = *step.lock().unwrap();
                if s == 0 {
                    match query {
                        "" => Json(json!({
                            "value": [
                                root(),
                                // Child arrives on page 1 BEFORE its parent folder on page 2.
                                {"id":"c1","name":"child.txt","parentReference":{"id":"d1","driveId":"drive"},
                                 "eTag":"\"c1\"","file":{"hashes":super::hashes::compute_all(child_bytes)},"size":child_bytes.len(),
                                 "lastModifiedDateTime":WHEN},
                                {"id":"f1","name":"a.txt","parentReference":{"id":"root","driveId":"drive"},
                                 "eTag":"\"e1\"","file":{"hashes":super::hashes::compute_all(v1_bytes)},"size":v1_bytes.len(),
                                 "lastModifiedDateTime":WHEN}
                            ],
                            "@odata.nextLink": format!("{base}?p=2")
                        })).into_response(),
                        "p=2" => Json(json!({
                            "value": [
                                {"id":"d1","name":"folder","parentReference":{"id":"root","driveId":"drive"},
                                 "eTag":"\"d1\"","folder":{},"lastModifiedDateTime":WHEN}
                            ],
                            "@odata.nextLink": format!("{base}?p=3")
                        })).into_response(),
                        "p=3" => Json(json!({
                            "value": [],
                            "@odata.deltaLink": format!("{base}?token=t1")
                        })).into_response(),
                        _ => panic!("unexpected query {query}"),
                    }
                } else {
                    match query {
                        "token=t1" => Json(json!({
                            "value": [
                                // Stale record superseded by page 2 (last-record-wins across pages).
                                {"id":"f1","name":"a.txt","parentReference":{"id":"root","driveId":"drive"},
                                 "eTag":"\"e1\"","file":{"hashes":super::hashes::compute_all(v1_bytes)},"size":v1_bytes.len(),
                                 "lastModifiedDateTime":WHEN}
                            ],
                            "@odata.nextLink": format!("{base}?u=2")
                        })).into_response(),
                        "u=2" => Json(json!({
                            "value": [
                                {"id":"f1","name":"a.txt","parentReference":{"id":"root","driveId":"drive"},
                                 "eTag":"\"e2\"","file":{"hashes":super::hashes::compute_all(v2_bytes)},"size":v2_bytes.len(),
                                 "lastModifiedDateTime":WHEN}
                            ],
                            "@odata.nextLink": format!("{base}?u=3")
                        })).into_response(),
                        "u=3" => {
                            if fail_page3.load(std::sync::atomic::Ordering::SeqCst) {
                                return Status::BAD_GATEWAY.into_response();
                            }
                            Json(json!({
                                "value": [],
                                "@odata.deltaLink": format!("{base}?token=t2")
                            })).into_response()
                        }
                        _ => panic!("unexpected query {query}"),
                    }
                }
            }
        }
    });
    runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });

    let config = Config {
        processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([
            ("test_endpoint".into(), format!("{origin}/v1.0")),
            ("access_token".into(), "test".into()),
            ("account_type".into(), "personal".into()),
        ]),
        credentials: BTreeMap::new(),
    };

    // Pass 1: 3 pages with child before parent.
    OneDriveSync::open(&root_dir, &state_dir, &config, true)?.sync_once()?;
    assert_eq!(fs::read(root_dir.join("folder/child.txt"))?, child_bytes);
    assert_eq!(fs::read(root_dir.join("a.txt"))?, v1_bytes);

    // Pass 2: page 3 fails -> cursor stays at t1 and local a.txt stays v1.
    *step.lock().unwrap() = 1;
    fail_page3.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(OneDriveSync::open(&root_dir, &state_dir, &config, false)?.sync_once().is_err());
    assert_eq!(fs::read(root_dir.join("a.txt"))?, v1_bytes);

    // Pass 3: page 3 succeeds -> replays from t1, last-record-wins applies v2.
    fail_page3.store(false, std::sync::atomic::Ordering::SeqCst);
    OneDriveSync::open(&root_dir, &state_dir, &config, false)?.sync_once()?;
    assert_eq!(fs::read(root_dir.join("a.txt"))?, v2_bytes);
    let recorded = polls.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            "", "p=2", "p=3", "token=t1", "u=2", "u=3", "u=3", "u=3", "u=3", "token=t1", "u=2",
            "u=3"
        ]
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn unchanged_local_same_name_new_remote_id_requires_prior_404_and_projects_exactly()->Result<()>{
    use cloudsync_base::{managed_local_security as security,model};
    let f=Fixture::new("business")?;
    f.remote().put("prior","same.bin",b"last-good");
    let mut sync=f.open(true)?;sync.sync_once()?;
    let target=f.root.join("same.bin");
    let old=fs::File::open(&target)?;
    let old_id=security::full_file_identity_handle(&old)?;
    let old_acl=security::acl_fingerprint_handle(&old)?;drop(old);
    let before=f.remote().downloads;
    {let mut graph=f.remote();graph.remove("prior");graph.put("next","same.bin",b"next-version");
        graph.deny_metadata_id=Some("prior".into());}
    let error=sync.sync_once().expect_err("403 is not confirmed absence");
    assert!(format!("{error:#}").contains("403"));
    assert_eq!(f.remote().downloads,before);
    assert_eq!(fs::read(&target)?,b"last-good");
    assert_eq!(security::full_file_identity_handle(&fs::File::open(&target)?)?,old_id);
    f.remote().deny_metadata_id=None;
    sync.sync_once()?;drop(sync);
    assert_eq!(fs::read(&target)?,b"next-version");
    let current=fs::File::open(&target)?;
    assert_ne!(security::full_file_identity_handle(&current)?,old_id);
    assert_eq!(security::acl_fingerprint_handle(&current)?,old_acl);drop(current);
    let retained=fs::read_dir(f.root.join(model::WORK))?.collect::<std::io::Result<Vec<_>>>()?;
    let archived=retained.iter().filter(|e|e.file_name().to_string_lossy().starts_with("retired-")).collect::<Vec<_>>();
    assert_eq!(archived.len(),1);
    assert_eq!(security::full_file_identity_handle(&fs::File::open(archived[0].path())?)?,old_id);
    assert_eq!(fs::read(archived[0].path())?,b"last-good");
    let db=rusqlite::Connection::open_with_flags(f.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (phase,raw):(i64,Vec<u8>)=db.query_row("SELECT phase,reserved FROM native_replacement_intent WHERE target='same.bin'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    assert_eq!(phase,8);
    let reservation:Value=serde_json::from_slice(&raw)?;
    assert_eq!(reservation["remote"]["prior_item"]["id"],"prior");
    assert_eq!(reservation["remote"]["item"]["id"],"next");
    drop(db);
    f.open(false)?.sync_once()?;
    assert_eq!(fs::read(&target)?,b"next-version");
    assert_eq!(f.remote().files.len(),1);
    Ok(())
}

#[test]
fn same_name_replacement_preserves_both_and_403_fails_closed() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("id1", "report.txt", b"original-v1");
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    let local = f.root.join("report.txt");
    assert_eq!(fs::read(&local)?, b"original-v1");

    // Remote deletes id1 and creates a brand-new item id2 at the same name while local edits.
    fs::write(&local, b"local-edit")?;
    {
        let mut graph = f.remote();
        graph.remove("id1");
        graph.put("id2", "report.txt", b"remote-replacement");
    }
    sync.sync_once()?;
    sync.sync_once()?;
    {
        let graph = f.remote();
        assert_eq!(graph.files.len(), 2, "must not silently overwrite replacement");
        assert_eq!(graph.files["id2"].1, b"remote-replacement");
        assert!(graph.files.values().any(|(_, b)| b == b"local-edit"));
    }

    // HTTP 403 permission denial on Graph must fail closed without leaking body.
    let origin = f.remote().origin.clone();
    let denied_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let socket = denied_runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
    let denied_origin = format!("http://{}", socket.local_addr()?);
    let denied_router = Router::new().fallback(|uri: Uri| async move {
        if uri.path() == "/v1.0/me/drive" {
            return Json(json!({"id":"drive","driveType":"business"})).into_response();
        }
        (
            Status::FORBIDDEN,
            Json(json!({"error":{"code":"accessDenied","message":"secret-acl-token-999"}})),
        )
            .into_response()
    });
    denied_runtime.spawn(async move { axum::serve(socket, denied_router).await.unwrap() });
    let denied_cfg = Config {
        processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: BTreeMap::from([
            ("test_endpoint".into(), format!("{denied_origin}/v1.0")),
            ("access_token".into(), "test".into()),
            ("account_type".into(), "business".into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let err = Drive::open(&denied_cfg)
        .err()
        .expect("expected 403 error from Drive::open");
    let msg = format!("{err:#}");
    assert!(msg.contains("403"), "expected 403 denial, got: {msg}");
    assert!(!msg.contains("secret-acl-token-999"), "leaked 403 body: {msg}");
    let _ = origin;
    Ok(())
}

#[test]
fn parallel_range_download_overlapping_206_and_200_fallback() -> Result<()> {
    cloudsync_base::storage_config::initialize_tls();
    let size: usize = 32 << 20; // Default threshold_mib=32 -> threads_for(32 MiB) == 2.
    assert!(cloudsync_base::transfer::threads_for(size as u64) >= 2);
    let payload: Arc<Vec<u8>> = Arc::new(
        (0..size)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect(),
    );
    let metadata = json!({
        "id":"big","name":"big.bin","file":{"hashes":super::hashes::compute_all(&payload)},
        "size":size,"eTag":"\"big-v1\"","lastModifiedDateTime":WHEN,
        "parentReference":{"id":"r","driveId":"d"}
    });
    let item = super::parse_item(metadata.clone())?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
    let base = format!("http://{}", socket.local_addr()?);

    let ignore_range = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let overlapped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let full_get_after_fallback = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let range_reqs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let app = Router::new().fallback({
        let payload = payload.clone();
        let metadata = metadata.clone();
        let signed = format!("{base}/cdn/big?sig=secret");
        let ignore_range = ignore_range.clone();
        let barrier = barrier.clone();
        let overlapped = overlapped.clone();
        let full_get_after_fallback = full_get_after_fallback.clone();
        let range_reqs = range_reqs.clone();
        move |req: axum::extract::Request| {
            let payload = payload.clone();
            let metadata = metadata.clone();
            let signed = signed.clone();
            let ignore_range = ignore_range.clone();
            let barrier = barrier.clone();
            let overlapped = overlapped.clone();
            let full_get_after_fallback = full_get_after_fallback.clone();
            let range_reqs = range_reqs.clone();
            async move {
                let path = req.uri().path().to_owned();
                if path == "/cdn/big" {
                    assert!(!req.headers().contains_key(reqwest::header::AUTHORIZATION));
                    if let Some(range) = req.headers().get(reqwest::header::RANGE) {
                        let n = range_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if ignore_range.load(std::sync::atomic::Ordering::SeqCst) {
                            // Simulate proxy silently ignoring Range and returning 200 full body.
                            return axum::http::Response::builder()
                                .status(Status::OK)
                                .body(axum::body::Body::from(payload.as_ref().clone()))
                                .unwrap();
                        }
                        if n < 2 {
                            // Prove two range requests are genuinely in flight simultaneously.
                            let res = tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                barrier.wait(),
                            )
                            .await;
                            assert!(res.is_ok(), "Range requests did not overlap in flight");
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
                        return axum::http::Response::builder()
                            .status(Status::PARTIAL_CONTENT)
                            .header("content-range", format!("bytes {a}-{b}/{}", payload.len()))
                            .header("content-length", slice.len().to_string())
                            .body(axum::body::Body::from(slice))
                            .unwrap();
                    }
                    full_get_after_fallback.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return axum::http::Response::builder()
                        .status(Status::OK)
                        .header("content-length", payload.len().to_string())
                        .body(axum::body::Body::from(payload.as_ref().clone()))
                        .unwrap();
                }
                if path.ends_with("/content") {
                    return (Status::FOUND, [("location", signed)]).into_response();
                }
                Json(metadata).into_response()
            }
        }
    });
    runtime.spawn(async move { axum::serve(socket, app).await.unwrap() });

    let drive = Drive {
        http: super::http::Http::new(&std::collections::HashMap::from([
            ("access_token".into(), "test".into()),
            ("test_endpoint".into(), format!("{base}/v1.0")),
        ]))?,
        drive_id: "d".into(),
        root_id: "r".into(),
        drive_root_id: "r".into(),
        actual_drive_type: None,
    };

    // 1. Overlapping 206 partial content responses.
    let mut out = Vec::with_capacity(size);
    drive.download(&item, 0, item.size, &mut out)?;
    assert!(overlapped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(range_reqs.load(std::sync::atomic::Ordering::SeqCst) >= 8);
    assert_eq!(out.len(), size);
    assert!(out == *payload);

    // 2. Range ignored (200 OK) -> falls back cleanly to single full-body GET.
    ignore_range.store(true, std::sync::atomic::Ordering::SeqCst);
    out.clear();
    drive.download(&item, 0, item.size, &mut out)?;
    assert_eq!(full_get_after_fallback.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(out.len(), size);
    assert!(out == *payload);
    Ok(())
}

#[cfg(windows)]
#[test]
fn review_conflict_five_choices_and_cursor_hold_across_pending_decision() -> Result<()> {
    use cloudsync_base::sync_decision::Review;
    use std::time::Duration;

    let session = test_pipe::acquire();
    let f = Fixture::new("personal")?;
    let t_old = "2026-01-01T00:00:10Z";
    let t_new = "2026-01-01T00:01:10Z";
    let t_tie = "2026-01-01T00:02:10Z";
    {
        let mut g = f.remote();
        g.put_with_mtime("root", "both", "both.txt", b"base-both", t_old);
        g.put_with_mtime("root", "rem", "rem.txt", b"base-rem", t_old);
        g.put_with_mtime("root", "loc", "loc.txt", b"base-loc", t_old);
        g.put_with_mtime("root", "lat_l", "lat_local.txt", b"base-ll", t_old);
        g.put_with_mtime("root", "lat_r", "lat_remote.txt", b"base-lr", t_old);
        g.put_with_mtime("root", "lat_t", "lat_tie.txt", b"base-lt", t_old);
    }
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    let (wroot, wstate) = sync.workspace_paths();
    let (wroot, wstate) = (wroot.to_owned(), wstate.to_owned());

    let set_mtime = |path: &std::path::Path, rfc: &str| -> Result<()> {
        let secs = super::parse_rfc3339(rfc)?;
        fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(super::unix_to_system_time(secs).unwrap())?;
        Ok(())
    };

    // Trigger a conflict on both.txt.
    fs::write(f.root.join("both.txt"), b"local-both")?;
    set_mtime(&f.root.join("both.txt"), t_new)?;
    f.remote()
        .put_with_mtime("root", "both", "both.txt", b"remote-both", t_old);

    let mut review = Review::default();

    // Pass 1 & Pass 2: view_details (no choice signaled) holds conflict even
    // after delta cursor advances past the remote edit (review_base holds old).
    for _ in 0..2 {
        session.clear();
        review.begin(&wroot, &wstate, None);
        sync.sync_with_review(&mut review)?;
        let notice = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
        assert_eq!(notice["count"], 1);
        assert_eq!(notice["items"][0]["path"], "both.txt");
        assert_eq!(notice["items"][0]["can_local"], true);
        assert_eq!(fs::read(f.root.join("both.txt"))?, b"local-both");
        assert_eq!(f.remote().files["both"].1, b"remote-both");
    }

    // Stale-decision guard: remote changes again after signal issued -> must hold again.
    let notice = {
        session.clear();
        review.begin(&wroot, &wstate, None);
        sync.sync_with_review(&mut review)?;
        session.wait_notice("conflict-held-v1", Duration::from_secs(5))?
    };
    test_pipe::signal_event("KeepLocal", notice["local"].as_str().unwrap())?;
    f.remote()
        .put_with_mtime("root", "both", "both.txt", b"remote-both-v2", t_old);
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let stale_held = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    assert_eq!(stale_held["count"], 1);
    assert_eq!(f.remote().files["both"].1, b"remote-both-v2");

    // Choose keep_both -> remote kept at primary name, local preserved in conflict sibling.
    test_pipe::signal_event("KeepBoth", stale_held["signal"].as_str().unwrap())?;
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert_eq!(fs::read(f.root.join("both.txt"))?, b"remote-both-v2");
    assert_eq!(f.remote().files["both"].1, b"remote-both-v2");
    let has_copy = fs::read_dir(&f.root)?
        .filter_map(Result::ok)
        .any(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("both.txt (OneDrive conflict ")
                && fs::read(e.path()).ok().as_deref() == Some(b"local-both".as_slice())
        });
    assert!(has_copy, "expected preserved local conflict copy");

    // Choose keep_remote on rem.txt.
    fs::write(f.root.join("rem.txt"), b"local-rem")?;
    f.remote()
        .put_with_mtime("root", "rem", "rem.txt", b"remote-rem", t_new);
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let n_rem = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    test_pipe::signal_event("KeepRemote", n_rem["remote"].as_str().unwrap())?;
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert_eq!(fs::read(f.root.join("rem.txt"))?, b"remote-rem");
    assert_eq!(f.remote().files["rem"].1, b"remote-rem");

    // Choose keep_local on loc.txt.
    fs::write(f.root.join("loc.txt"), b"local-loc")?;
    f.remote()
        .put_with_mtime("root", "loc", "loc.txt", b"remote-loc", t_new);
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let n_loc = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    test_pipe::signal_event("KeepLocal", n_loc["local"].as_str().unwrap())?;
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert_eq!(fs::read(f.root.join("loc.txt"))?, b"local-loc");
    assert_eq!(f.remote().files["loc"].1, b"local-loc");

    // Choose keep_latest across 3 files: local newer, remote newer, same-second tie (keep both).
    fs::write(f.root.join("lat_local.txt"), b"ll-local")?;
    set_mtime(&f.root.join("lat_local.txt"), t_new)?;
    f.remote()
        .put_with_mtime("root", "lat_l", "lat_local.txt", b"ll-remote", t_old);

    fs::write(f.root.join("lat_remote.txt"), b"lr-local")?;
    set_mtime(&f.root.join("lat_remote.txt"), t_old)?;
    f.remote()
        .put_with_mtime("root", "lat_r", "lat_remote.txt", b"lr-remote", t_new);

    fs::write(f.root.join("lat_tie.txt"), b"lt-local")?;
    set_mtime(&f.root.join("lat_tie.txt"), t_tie)?;
    f.remote()
        .put_with_mtime("root", "lat_t", "lat_tie.txt", b"lt-remote", t_tie);

    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let n_lat = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    assert_eq!(n_lat["count"], 3);
    test_pipe::signal_event("KeepLatest", n_lat["latest"].as_str().unwrap())?;
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;

    assert_eq!(f.remote().files["lat_l"].1, b"ll-local");
    assert_eq!(fs::read(f.root.join("lat_local.txt"))?, b"ll-local");
    assert_eq!(fs::read(f.root.join("lat_remote.txt"))?, b"lr-remote");
    assert_eq!(f.remote().files["lat_r"].1, b"lr-remote");
    assert_eq!(fs::read(f.root.join("lat_tie.txt"))?, b"lt-remote");
    let tie_copy = fs::read_dir(&f.root)?
        .filter_map(Result::ok)
        .any(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("lat_tie.txt (OneDrive conflict ")
                && fs::read(e.path()).ok().as_deref() == Some(b"lt-local".as_slice())
        });
    assert!(tie_copy, "same-second tie must keep both versions");
    Ok(())
}

#[cfg(windows)]
#[test]
fn review_missing_item_restore_remove_and_protected_blocks() -> Result<()> {
    use cloudsync_base::sync_decision::Review;
    use std::time::Duration;

    let session = test_pipe::acquire();
    let f = Fixture::new("business")?;
    {
        let mut g = f.remote();
        g.put("del", "delete_me.txt", b"bye");
        g.put("res", "restore_me.txt", b"back");
        g.put("chg", "changed_me.txt", b"v1");
        g.folder("root", "dir", "nonempty");
        g.put_in("dir", "child", "nested.txt", b"keep");
    }
    let mut sync = f.open(true)?;
    // delete_remote = false; explicit selection must still remove ONLY eligible item.
    sync.set_deletions(false, false);
    sync.sync_once()?;
    let (wroot, wstate) = sync.workspace_paths();
    let (wroot, wstate) = (wroot.to_owned(), wstate.to_owned());

    // Offline local deletions + remote edit on changed_me.txt.
    fs::remove_file(f.root.join("delete_me.txt"))?;
    fs::remove_file(f.root.join("restore_me.txt"))?;
    fs::remove_file(f.root.join("changed_me.txt"))?;
    fs::remove_dir_all(f.root.join("nonempty"))?;
    f.remote().put("chg", "changed_me.txt", b"v2");

    let mut review = Review::default();
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let held = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;
    let items = held["items"].as_array().unwrap();
    // Sorted order: changed_me.txt, delete_me.txt, nonempty, restore_me.txt
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["path"], "changed_me.txt");
    assert_eq!(items[0]["blocked"], "changed");
    assert_eq!(items[1]["path"], "delete_me.txt");
    assert_eq!(items[1]["blocked"], "");
    assert_eq!(items[2]["path"], "nonempty");
    assert_eq!(items[2]["blocked"], "nonempty");
    assert_eq!(items[3]["path"], "restore_me.txt");
    assert_eq!(items[3]["blocked"], "");

    // Attempting to remove a protected item (2 on changed_me.txt) must be rejected fail-closed.
    test_pipe::signal_selection(held["apply"].as_str().unwrap(), &[2, 0, 0, 0])?;
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert!(f.remote().files.contains_key("chg"), "protected item must not be deleted");
    let held2 = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;

    // Explicitly restore restore_me.txt (index 3 -> 1).
    test_pipe::signal_selection(held2["apply"].as_str().unwrap(), &[0, 0, 0, 1])?;
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert_eq!(fs::read(f.root.join("restore_me.txt"))?, b"back");
    let held3 = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;
    assert_eq!(held3["count"], 3);

    // Explicitly delete delete_me.txt (index 1 -> 2), leaving changed_me.txt and nonempty intact.
    test_pipe::signal_selection(held3["apply"].as_str().unwrap(), &[0, 2, 0])?;
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    assert!(!f.remote().files.contains_key("del"));
    assert!(f.remote().files.contains_key("chg"));
    assert!(f.remote().files.contains_key("dir"));
    assert!(f.remote().files.contains_key("child"));
    Ok(())
}

#[cfg(windows)]
#[test]
fn local_retained_exclude_preserves_local_and_keep_reuploads() -> Result<()> {
    use cloudsync_base::sync_decision::Review;
    use std::time::Duration;
    let f = Fixture::new("personal")?;
    let session = test_pipe::acquire();
    {
        let mut g = f.remote();
        g.folder("root", "dir_keep", "keep_dir");
        g.put_in("dir_keep", "f_keep", "a.txt", b"keep-payload");
        g.folder("root", "dir_excl", "excl_dir");
        g.put_in("dir_excl", "f_excl", "b.txt", b"excl-payload");
    }
    let mut sync = f.open(true)?;
    sync.set_deletions(false, false);
    sync.sync_once()?;
    let (wroot, wstate) = sync.workspace_paths();
    let (wroot, wstate) = (wroot.to_owned(), wstate.to_owned());

    // Delete both folders remotely while local copies remain intact.
    {
        let mut g = f.remote();
        g.remove("f_keep");
        g.remove("dir_keep");
        g.remove("f_excl");
        g.remove("dir_excl");
    }

    let mut review = Review::default();
    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    let offer = session.wait_notice("local-retained-v1", Duration::from_secs(5))?;
    let items = offer["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    // Sorted order: excl_dir (3 = ExcludeLocal), keep_dir (1 = KeepAndUpload)
    assert_eq!(items[0]["path"], "excl_dir");
    assert_eq!(items[1]["path"], "keep_dir");
    test_pipe::signal_local_retained(offer["apply"].as_str().unwrap(), &[3, 1])?;

    session.clear();
    review.begin(&wroot, &wstate, None);
    sync.sync_with_review(&mut review)?;
    // Excluded folder and its file MUST still exist locally and NOT be retired.
    assert_eq!(fs::read(f.root.join("excl_dir/b.txt"))?, b"excl-payload");
    assert!(f.remote().child("root", "excl_dir").is_none());
    // Kept folder and its file MUST be re-uploaded to OneDrive.
    assert!(f.remote().child("root", "keep_dir").is_some());
    let new_keep_id = f.remote().child("root", "keep_dir").unwrap()["id"].as_str().unwrap().to_owned();
    assert!(f.remote().child(&new_keep_id, "a.txt").is_some());
    Ok(())
}

/// Actual Graph transport + ordinary sync pass, not a direct actor-only test.
/// 512 MiB logical bytes travel through a bounded self-describing decoder;
/// the test's synthetic wire is compressed so the mock does not need a 512
/// MiB response buffer for each HTTP range.
#[cfg(windows)]
#[test]
#[ignore="large native replacement acceptance; run explicitly"]
fn existing_graph_replacement_512mib_projects_native_receipt_and_keeps_old_inode()->Result<()>{
    use cloudsync_base::{managed_local_security as security,model};
    use wps365_sdk::transform::{CompressModeV2,TransformConfigV2,TransformV2};
    use std::io::Read;
    let f=Fixture::new("personal")?;
    let codec=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Zstd,..Default::default()})?;
    let extent=512usize*1024*1024;
    let payload=noise(1024*1024,11).repeat(512);
    assert_eq!(payload.len(),extent);
    let old_digest=blake3::hash(&payload);
    f.remote().put("a","large.bin",&codec.encode_bytes(&payload)?);
    drop(payload);
    let mut sync=f.open(true)?;
    sync.sync_once()?;
    let local=f.root.join("large.bin");
    let old_file=fs::File::open(&local)?;
    let old_id=security::full_file_identity_handle(&old_file)?;
    let old_acl=security::acl_fingerprint_handle(&old_file)?;
    drop(old_file);
    let payload=noise(1024*1024,12).repeat(512);
    let new_digest=blake3::hash(&payload);
    f.remote().put("a","large.bin",&codec.encode_bytes(&payload)?);
    drop(payload);
    sync.sync_once()?;
    drop(sync);
    let digest=|path:&std::path::Path|->Result<blake3::Hash>{
        let mut file=fs::File::open(path)?;assert_eq!(file.metadata()?.len(),extent as u64);
        let mut buf=vec![0u8;1024*1024];let mut h=blake3::Hasher::new();
        loop{let n=file.read(&mut buf)?;if n==0{break}h.update(&buf[..n]);}Ok(h.finalize())
    };
    assert_eq!(digest(&local)?,new_digest);
    let current=fs::File::open(&local)?;
    assert_ne!(security::full_file_identity_handle(&current)?,old_id);
    assert_eq!(security::acl_fingerprint_handle(&current)?,old_acl);
    drop(current);
    let work=f.root.join(model::WORK);
    let retained=fs::read_dir(&work)?.collect::<std::io::Result<Vec<_>>>()?;
    let archived=retained.iter().filter(|e|e.file_name().to_string_lossy().starts_with("retired-")).collect::<Vec<_>>();
    assert_eq!(archived.len(),1);
    assert_eq!(security::full_file_identity_handle(&fs::File::open(archived[0].path())?)?,old_id);
    assert_eq!(digest(&archived[0].path())?,old_digest);
    for e in fs::read_dir(&f.root)?{
        assert!(!cloudsync_base::native_replacement::is_target_parent_candidate_name(&e?.path()));
    }
    let db=rusqlite::Connection::open_with_flags(f.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let phases:Vec<i64>=db.prepare("SELECT phase FROM native_replacement_intent WHERE target='large.bin'")?.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
    assert_eq!(phases,vec![8]);
    drop(db);
    f.open(false)?.sync_once()?;
    assert_eq!(digest(&local)?,new_digest);
    Ok(())
}

#[test]
fn management_metadata_observation_is_scoped_and_never_downloads_or_writes()->Result<()> {
    let mut f=Fixture::new("business")?;
    f.config.options.insert("drive_id".into(),"drive".into());
    f.config.options.insert("root".into(),"selected".into());
    let expected={let mut g=f.remote();g.folder("root","selected-id","selected");
        g.put("outside","outside.txt",b"foreign");g.put_in("selected-id","inside","inside.txt",b"payload")};
    let drive=super::Drive::open(&f.config)?;
    let actual=drive.store_observe_existing_object("inside.txt")?;
    assert_eq!(actual.root_id,"selected-id");assert_eq!(actual.parent_id,"selected-id");
    assert_eq!(actual.object_id,"inside");assert_eq!(actual.stored_bytes,7);
    assert_eq!(actual.version,expected["eTag"].as_str().unwrap());
    assert_eq!(actual.condition.as_deref(),expected["eTag"].as_str());
    assert!(drive.store_observe_existing_object("outside.txt").is_err());
    assert!(drive.store_observe_existing_object("selected").is_err());
    f.remote().deny_metadata_id=Some("inside".into());
    assert!(drive.store_observe_existing_object("inside.txt").is_err());
    let g=f.remote();assert_eq!(g.downloads,0);assert_eq!(g.delete_requests,0);
    assert_eq!(g.files.len(),3);assert_eq!(g.files["inside"].1,b"payload");
    assert_eq!(g.files["outside"].1,b"foreign");assert_eq!(g.files["inside"].0,expected);
    Ok(())
}
