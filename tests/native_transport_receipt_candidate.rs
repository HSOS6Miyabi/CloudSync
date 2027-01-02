#![cfg(windows)]
// Two defensive ordinary-operation checks. Dedicated loopback and synthetic files only.
use axum::{extract::Request, http::StatusCode, middleware::{self, Next}, Router};
use cloudsync::{cloud::file_id, index::Mutation, model::{digest, manifest, new_id, Entry},
    server::{Missing, Server, Upload}, storage::Version};
use cloudsync_base::managed_local_security as security;
use std::{fs, net::Shutdown, os::windows::fs::MetadataExt, path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, time::{Duration, SystemTime}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::oneshot, task::JoinHandle,
    time::timeout};

const WAIT: Duration = Duration::from_secs(8);
const NAME: &str = "ordinary.bin";
const NEIGHBOR: &str = "adjacent.bin";
const OLD: &[u8] = b"retained earlier local fixture version\n";
const NEW: &[u8] = b"complete replacement fixture bytes\n";
const ADJACENT: &[u8] = b"independent adjacent fixture bytes\n";

fn temp_root() -> tempfile::TempDir {
    let parent = PathBuf::from(std::env::var_os("CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT")
        .expect("explicit disposable D: fixture parent required"));
    assert!(parent.is_absolute());
    assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
    for ancestor in parent.ancestors() {
        let meta = fs::symlink_metadata(ancestor).unwrap();
        assert!(meta.is_dir() && meta.file_attributes() & 0x400 == 0, "non-reparse parent required");
    }
    tempfile::Builder::new().prefix("native-transport-").tempdir_in(parent).unwrap()
}

fn identity(path: &Path) -> String {
    let id = file_id(path).unwrap();
    assert!(!id.is_empty());
    id
}

struct Local {
    addr: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Local {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, done) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(cloudsync::listener::low_latency(listener), app).with_graceful_shutdown(async { let _ = done.await; }).await
        });
        Self { addr, stop, task }
    }

    fn url(&self, path: &str) -> String { format!("http://{}{path}", self.addr) }

    async fn finish(self) {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.expect("fixture did not stop").unwrap().unwrap();
    }
}

struct Fixture {
    _scratch: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    auth: String,
    upload: Upload,
    sequence: u64,
    old: Entry,
    old_id: String,
    old_full_id: String,
    old_acl: String,
    history_acl: Option<security::HistoryAclTransition>,
    adjacent: Entry,
    adjacent_mtime: SystemTime,
}

impl Fixture {
    fn new() -> (Self, Server) {
        let scratch = temp_root();
        let root = scratch.path().join("server");
        let state = scratch.path().join("index");
        fs::create_dir(&root).unwrap();
        fs::write(root.join(NAME), OLD).unwrap();
        fs::write(root.join(NEIGHBOR), ADJACENT).unwrap();
        let old_id = identity(&root.join(NAME));
        let original = fs::File::open(root.join(NAME)).unwrap();
        let old_full_id = security::full_file_identity_handle(&original).unwrap();
        let old_acl = security::acl_fingerprint_handle(&original).unwrap();
        drop(original);
        let adjacent_mtime = fs::metadata(root.join(NEIGHBOR)).unwrap().modified().unwrap();
        let auth = format!("local-disposable-{}", new_id());
        let server = Server::open(&root, &state, auth.clone()).unwrap();
        let (epoch, sequence, old, adjacent) = {
            let db = server.db.lock().unwrap();
            (db.epoch().unwrap(), db.seq().unwrap(), db.entry(NAME).unwrap(), db.entry(NEIGHBOR).unwrap())
        };
        let manifest = manifest(NEW).unwrap();
        let mutation = Mutation { id: digest(format!("native-loopback-{}", new_id()).as_bytes()), path: NAME.into(), epoch,
            basis: old.revision, entry: manifest.entry() };
        (Self { _scratch: scratch, root, state, auth, upload: Upload { mutation, manifest },
            sequence, old, old_id, old_full_id, old_acl, history_acl: None, adjacent, adjacent_mtime }, server)
    }

    // The durable replacement test requires a genuinely product-created old
    // file, not an imported fixture with a hosted runner's default owner.
    // Seed through the ordinary authenticated loopback before any commit
    // barrier/counting middleware for the actual replacement is installed.
    async fn new_product_seeded() -> (Self, Server) {
        let scratch=temp_root();
        let root=scratch.path().join("server");let state=scratch.path().join("index");
        fs::create_dir(&root).unwrap();
        fs::write(root.join(NEIGHBOR),ADJACENT).unwrap();
        let adjacent_mtime=fs::metadata(root.join(NEIGHBOR)).unwrap().modified().unwrap();
        let auth=format!("local-disposable-{}",new_id());
        let server=Server::open(&root,&state,auth.clone()).unwrap();
        let (epoch,before,adjacent)={
            let db=server.db.lock().unwrap();
            assert!(!db.entry(NAME).unwrap().exists()&&db.pending().unwrap().is_none());
            (db.epoch().unwrap(),db.seq().unwrap(),db.entry(NEIGHBOR).unwrap())
        };
        assert!(fs::symlink_metadata(root.join(NAME)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
        let manifest=manifest(OLD).unwrap();
        let seed=Mutation{id:digest(format!("native-initial-seed-{}",new_id()).as_bytes()),path:NAME.into(),epoch:epoch.clone(),basis:0,entry:manifest.entry()};
        let upload=Upload{mutation:seed.clone(),manifest};
        let peer=Local::start(server.router()).await;
        let c=client();
        let missing:Missing=c.post(peer.url("/v1/upload")).bearer_auth(&auth).json(&upload)
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        assert!(missing.committed.is_none()&&!missing.missing.is_empty());
        for index in missing.missing{
            let part=&upload.manifest.chunks[index];let start=part.offset as usize;let end=start+part.len as usize;
            assert_eq!(c.put(peer.url(&format!("/v1/upload/chunk?id={}&index={index}",seed.id))).bearer_auth(&auth)
                .body(OLD[start..end].to_vec()).send().await.unwrap().status(),StatusCode::NO_CONTENT);
        }
        let staged:Missing=c.post(peer.url("/v1/upload")).bearer_auth(&auth).json(&upload)
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        assert!(staged.committed.is_none()&&staged.missing.is_empty());
        let committed:Entry=c.post(peer.url("/v1/commit")).bearer_auth(&auth).json(&seed)
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        drop(c);peer.finish().await;
        let old_id=identity(&root.join(NAME));
        let original=fs::File::open(root.join(NAME)).unwrap();
        let old_full_id=security::full_file_identity_handle(&original).unwrap();
        let old_acl=security::acl_fingerprint_handle(&original).unwrap();
        let history_acl=security::history_acl_plan(&original).unwrap();
        assert_eq!(history_acl.original_acl,old_acl);
        drop(original);
        let (sequence,old)={
            let db=server.db.lock().unwrap();let old=db.entry(NAME).unwrap();
            assert_eq!(db.seq().unwrap(),before+1);assert_eq!(db.epoch().unwrap(),epoch);
            assert!(db.pending().unwrap().is_none());
            assert_eq!(db.receipt(&seed).unwrap(),Some(committed.clone()));
            assert_eq!(old.wire(),committed);assert_eq!(old.file_key,old_id);assert_eq!(old.hash,digest(OLD));
            assert!(cloudsync::storage::list(&db,Some(NAME),None,100).unwrap().is_empty());
            assert_eq!(cloudsync::storage::staging(&server.w).unwrap(),0);
            assert_eq!(db.entry(NEIGHBOR).unwrap(),adjacent);
            (db.seq().unwrap(),old)
        };
        assert_eq!(fs::read(root.join(NAME)).unwrap(),OLD);
        assert_eq!(fs::read(root.join(NEIGHBOR)).unwrap(),ADJACENT);
        assert_eq!(fs::metadata(root.join(NEIGHBOR)).unwrap().modified().unwrap(),adjacent_mtime);
        let manifest=cloudsync::model::manifest(NEW).unwrap();
        let mutation=Mutation{id:digest(format!("native-loopback-{}",new_id()).as_bytes()),path:NAME.into(),epoch,
            basis:old.revision,entry:manifest.entry()};
        assert_ne!(mutation.id,seed.id);
        (Self{_scratch:scratch,root,state,auth,upload:Upload{mutation,manifest},sequence,old,old_id,old_full_id,old_acl,history_acl:Some(history_acl),adjacent,adjacent_mtime},server)
    }

    fn open(&self) -> Server { Server::open(&self.root, &self.state, self.auth.clone()).unwrap() }

    fn adjacent_unchanged(&self, server: &Server) {
        let db = server.db.lock().unwrap();
        let actual = db.entry(NEIGHBOR).unwrap();
        assert!(actual.same(&self.adjacent));
        assert_eq!(actual.revision, self.adjacent.revision);
        assert_eq!(fs::read(self.root.join(NEIGHBOR)).unwrap(), ADJACENT);
        assert_eq!(fs::metadata(self.root.join(NEIGHBOR)).unwrap().modified().unwrap(), self.adjacent_mtime);
    }

    fn no_publication(&self, server: &Server) {
        {
            let db = server.db.lock().unwrap();
            assert_eq!(db.seq().unwrap(), self.sequence);
            assert!(db.pending().unwrap().is_none());
            assert!(db.receipt(&self.upload.mutation).unwrap().is_none());
            assert!(cloudsync::storage::list(&db, Some(NAME), None, 100).unwrap().is_empty());
            let live = db.entry(NAME).unwrap();
            assert!(live.same(&self.old));
            assert_eq!(live.revision, self.old.revision);
        }
        assert_eq!(fs::read(self.root.join(NAME)).unwrap(), OLD);
        assert_eq!(identity(&self.root.join(NAME)), self.old_id);
        let original=fs::File::open(self.root.join(NAME)).unwrap();
        assert_eq!(security::full_file_identity_handle(&original).unwrap(), self.old_full_id);
        assert_eq!(security::acl_fingerprint_handle(&original).unwrap(), self.old_acl);
        drop(original);
        self.adjacent_unchanged(server);
    }

    fn publication(&self, server: &Server) -> (Entry, Version, String) {
        let (entry, historical) = {
            let db = server.db.lock().unwrap();
            assert_eq!(db.seq().unwrap(), self.sequence + 1);
            assert!(db.pending().unwrap().is_none());
            let receipt_count: i64 = db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",
                [&self.upload.mutation.id], |row| row.get(0)).unwrap();
            assert_eq!(receipt_count, 1);
            let entry = db.receipt(&self.upload.mutation).unwrap().expect("persistent receipt");
            let live=db.entry(NAME).unwrap();
            assert_eq!(live.wire(), entry);
            assert_eq!(live.file_key, identity(&self.root.join(NAME)));
            assert_eq!(entry.hash, digest(NEW));
            let mut versions = cloudsync::storage::list(&db, Some(NAME), None, 100).unwrap();
            assert_eq!(versions.len(), 1);
            let historical = versions.pop().unwrap();
            assert!(historical.entry.same(&self.old));
            (entry, historical)
        };
        let visible_path=self.root.join(NAME);
        let visible=fs::File::open(&visible_path).unwrap();
        let visible_full_id=security::full_file_identity_handle(&visible).unwrap();
        assert_eq!(security::acl_fingerprint_handle(&visible).unwrap(),self.old_acl);
        let visible_bytes=fs::read(&visible_path).unwrap();
        assert_eq!(visible_bytes, NEW);
        assert_eq!(digest(&visible_bytes),entry.hash);
        let archived = server.w.work.join(format!("retired-{}", historical.id));
        let archived_id = identity(&archived);
        let archived_file=fs::File::open(&archived).unwrap();
        let archive_full_id=security::full_file_identity_handle(&archived_file).unwrap();
        // Native replacement retires the original inode, not a copied archive.
        assert_eq!(archived_id, self.old_id);
        assert_eq!(archive_full_id,self.old_full_id);
        assert_ne!(archived_id, identity(&visible_path));
        assert_ne!(archive_full_id,visible_full_id);
        let archive_bytes=fs::read(&archived).unwrap();
        assert_eq!(archive_bytes, OLD);
        assert_eq!(digest(&archive_bytes),historical.entry.hash);
        let acl=self.history_acl.as_ref().expect("product-created original archive ACL plan");
        security::history_acl_verify(&archived_file,acl).unwrap();
        assert_eq!(security::acl_fingerprint_handle(&archived_file).unwrap(),acl.archive_acl);
        drop(visible);
        drop(archived_file);
        assert_eq!(cloudsync::storage::staging(&server.w).unwrap(),0);
        self.adjacent_unchanged(server);
        eprintln!("NATIVE_RETIREMENT fixture old={} archive={} visible={} history={} prior_b3={} visible_b3={} receipt_count=1 staging=0",self.old_full_id,archive_full_id,visible_full_id,historical.id,historical.entry.hash,entry.hash);
        (entry, historical, visible_full_id)
    }

    async fn prepare(&self, peer: &Local, client: &reqwest::Client) -> Missing {
        client.post(peer.url("/v1/upload")).bearer_auth(&self.auth).json(&self.upload)
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap()
    }

    async fn stage(&self, peer: &Local, client: &reqwest::Client) {
        let missing = self.prepare(peer, client).await;
        assert!(missing.committed.is_none() && !missing.missing.is_empty());
        for index in missing.missing {
            let chunk = &self.upload.manifest.chunks[index];
            let start = chunk.offset as usize;
            let stop = start + chunk.len as usize;
            let response = client.put(peer.url(&format!("/v1/upload/chunk?id={}&index={index}", self.upload.mutation.id)))
                .bearer_auth(&self.auth).body(NEW[start..stop].to_vec()).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }
        let completed = self.prepare(peer, client).await;
        assert!(completed.missing.is_empty() && completed.committed.is_none(),
            "acknowledged complete staged data is not a commit");
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(WAIT).build().unwrap()
}

async fn send_raw(peer: &Local, path: &str, token: &str, body: &[u8]) -> TcpStream {
    let mut stream = timeout(WAIT, TcpStream::connect(peer.addr)).await.unwrap().unwrap();
    let header = format!("POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        peer.addr, body.len());
    timeout(WAIT, async {
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
    }).await.unwrap();
    stream
}

async fn read_prepared_on_same_connection(stream: &mut TcpStream) -> Missing {
    timeout(WAIT, async {
        let mut header = Vec::new();
        loop {
            assert!(header.len() < 8192, "fixture response header exceeds limit");
            header.push(stream.read_u8().await.expect("complete prepare response"));
            if header.ends_with(b"\r\n\r\n") { break; }
        }
        let header = std::str::from_utf8(&header).unwrap();
        let mut lines = header.split("\r\n");
        assert_eq!(lines.next().and_then(|line| line.split(' ').nth(1)), Some("200"));
        let lengths: Vec<_> = lines.filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("Content-Length").then_some(value.trim())
        }).collect();
        assert_eq!(lengths.len(), 1, "ordinary JSON response must have one length");
        let n = lengths[0].parse::<usize>().unwrap();
        assert!((1..=8192).contains(&n));
        let mut body = vec![0; n];
        stream.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }).await.unwrap()
}

fn disconnect(stream: TcpStream) {
    let stream = stream.into_std().unwrap();
    stream.shutdown(Shutdown::Both).unwrap();
    drop(stream);
}

#[tokio::test]
async fn complete_stage_cancel_before_commit_preserves_old_version_over_loopback_reopen() {
    let (f, server) = Fixture::new();
    let commit_seen = Arc::new(AtomicUsize::new(0));
    let counter = commit_seen.clone();
    let router = server.router().layer(middleware::from_fn(move |request: Request, next: Next| {
        let counter = counter.clone();
        async move {
            if request.method() == axum::http::Method::POST && request.uri().path() == "/v1/commit" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            next.run(request).await
        }
    }));
    let peer = Local::start(router).await;
    f.stage(&peer, &client()).await;
    let body = serde_json::to_vec(&f.upload).unwrap();
    let mut stream = send_raw(&peer, "/v1/upload", &f.auth, &body).await;
    // Read the complete prepare acknowledgement on the same physical socket we will close.
    // This separates real before-commit disconnect from cancellation inside an active commit.
    let acknowledged = read_prepared_on_same_connection(&mut stream).await;
    assert!(acknowledged.missing.is_empty() && acknowledged.committed.is_none());
    f.no_publication(&server);
    disconnect(stream);
    peer.finish().await;
    assert_eq!(commit_seen.load(Ordering::SeqCst), 0, "cancelled client emitted a commit");
    drop(server);

    let reopened = f.open();
    f.no_publication(&reopened);
    let peer = Local::start(reopened.router()).await;
    let staging = f.prepare(&peer, &client()).await;
    assert!(staging.missing.is_empty() && staging.committed.is_none());
    f.no_publication(&reopened);
    peer.finish().await;
}

#[tokio::test]
async fn durable_commit_with_unreceived_loopback_reply_retries_without_second_publication() {
    let (f, server) = Fixture::new_product_seeded().await;
    let (ready_tx, ready_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let gate = Arc::new(Mutex::new(Some((ready_tx, release_rx))));
    let guarded = server.router().layer(middleware::from_fn(move |request: Request, next: Next| {
        let gate = gate.clone();
        async move {
            let is_commit = request.method() == axum::http::Method::POST && request.uri().path() == "/v1/commit";
            let response = next.run(request).await;
            if is_commit {
                let (ready, release) = gate.lock().unwrap().take().expect("single gated commit");
                ready.send(response.status()).unwrap();
                timeout(WAIT, release).await.expect("client close barrier timed out").unwrap();
            }
            response
        }
    }));
    let peer = Local::start(guarded).await;
    f.stage(&peer, &client()).await;
    f.no_publication(&server);

    let payload = serde_json::to_vec(&f.upload.mutation).unwrap();
    let mut socket = send_raw(&peer, "/v1/commit", &f.auth, &payload).await;
    assert_eq!(timeout(WAIT, ready_rx).await.unwrap().unwrap(), StatusCode::OK);
    // The product handler is done, but no HTTP response was released yet.
    let (expected_receipt, expected_historical, expected_visible_id) = f.publication(&server);
    let mut premature = [0_u8; 1];
    assert!(timeout(Duration::from_millis(150), socket.read(&mut premature)).await.is_err(),
        "socket produced a byte, EOF, or transport error before the held reply was released");
    disconnect(socket);
    // Transport may already have dropped the response future after the verified close.
    let _ = release_tx.send(());
    peer.finish().await;
    drop(server);

    let reopened = f.open();
    let (receipt, history, reopened_visible_id) = f.publication(&reopened);
    assert_eq!(receipt, expected_receipt);
    assert_eq!(history.id, expected_historical.id);
    assert_eq!(reopened_visible_id,expected_visible_id);
    let peer = Local::start(reopened.router()).await;
    let retry = client();
    let recovered = f.prepare(&peer, &retry).await;
    assert!(recovered.missing.is_empty());
    assert_eq!(recovered.committed, Some(expected_receipt.clone()));
    let response = retry.post(peer.url("/v1/commit")).bearer_auth(&f.auth).json(&f.upload.mutation)
        .send().await.unwrap().error_for_status().unwrap();
    assert_eq!(response.json::<Entry>().await.unwrap(), expected_receipt);
    let version = retry.get(peer.url(&format!("/v1/history/file?id={}", history.id)))
        .bearer_auth(&f.auth).send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();
    assert_eq!(version.as_ref(), OLD);
    let (actual, actual_history, retry_visible_id) = f.publication(&reopened);
    assert_eq!(actual, expected_receipt);
    assert_eq!(actual_history.id, expected_historical.id);
    assert_eq!(retry_visible_id,expected_visible_id);
    drop(retry);
    peer.finish().await;
}

// Ordinary transfer measurement: route class and observed 2xx only, no URLs,
// queries, headers, payload logging or credentials. This is not wire-byte accounting.
#[tokio::test]
async fn ordinary_native_localized_edit_counts_chunk_requests_and_preserves_history() {
    #[derive(Default)]
    struct Count { put:AtomicUsize, put_ok:AtomicUsize, get:AtomicUsize, get_ok:AtomicUsize }
    impl Count {
        fn snapshot(&self)->(usize,usize,usize,usize){
            (self.put.load(Ordering::SeqCst),self.put_ok.load(Ordering::SeqCst),
             self.get.load(Ordering::SeqCst),self.get_ok.load(Ordering::SeqCst))
        }
    }
    fn difference(before:(usize,usize,usize,usize),after:(usize,usize,usize,usize))->(usize,usize,usize,usize){
        (after.0-before.0,after.1-before.1,after.2-before.2,after.3-before.3)
    }
    async fn ordinary_sync(peer:&Local,root:&Path,state:&Path,auth:&str){
        let (root,state,url,auth)=(root.to_owned(),state.to_owned(),peer.url(""),auth.to_owned());
        // The external owned-test supervisor must also bound this process;
        // spawn_blocking can outlive a dropped timeout future.
        let task=tokio::task::spawn_blocking(move||{
            let mut c=cloudsync::client::Client::open(&root,&state,url,auth,false)?;
            c.set_parallelism(2)?;c.sync_once(true)
        });
        timeout(Duration::from_secs(60),task).await.expect("ordinary synthetic sync timed out").unwrap().unwrap();
    }
    let scratch=temp_root();
    let root=scratch.path().join("server");let state=scratch.path().join("index");
    let a=scratch.path().join("client-a");let sa=scratch.path().join("state-a");
    let b=scratch.path().join("client-b");let sb=scratch.path().join("state-b");
    for path in [&root,&a,&b]{fs::create_dir(path).unwrap();}
    let auth=format!("local-disposable-{}",new_id());
    let server=Server::open(&root,&state,auth.clone()).unwrap();
    let counts=Arc::new(Count::default());let counter=counts.clone();
    let router=server.router().layer(middleware::from_fn(move|request:Request,next:Next|{
        let counter=counter.clone();
        async move {
            use axum::http::Method;
            let put=request.method()==Method::PUT&&request.uri().path()=="/v1/upload/chunk";
            let get=request.method()==Method::GET&&request.uri().path()=="/v1/chunk";
            if put{counter.put.fetch_add(1,Ordering::SeqCst);}
            if get{counter.get.fetch_add(1,Ordering::SeqCst);}
            let response=next.run(request).await;
            if response.status().is_success(){
                if put{counter.put_ok.fetch_add(1,Ordering::SeqCst);}
                if get{counter.get_ok.fetch_add(1,Ordering::SeqCst);}
            }
            response
        }
    }));
    let peer=Local::start(router).await;
    // Deterministic ordinary bytes; no downloaded user fixture and no random
    // service behavior. Derive expected overlap from actual manifests.
    let mut old=vec![0u8;4*1024*1024];let mut seed=0x6d1f_9835_71a4_efb9u64;
    for byte in &mut old{seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;*byte=seed as u8;}
    let mut next=old.clone();for byte in &mut next[2*1024*1024..2*1024*1024+8192]{*byte^=0x5b;}
    let mo=manifest(&old[..]).unwrap();let mn=manifest(&next[..]).unwrap();
    assert!(mo.valid()&&mn.valid()&&mo.hash!=mn.hash);
    let old_keys:std::collections::BTreeSet<_>=mo.chunks.iter().map(|c|(&c.hash,c.len)).collect();
    let new_keys:std::collections::BTreeSet<_>=mn.chunks.iter().map(|c|(&c.hash,c.len)).collect();
    assert_eq!(old_keys.len(),mo.chunks.len());assert_eq!(new_keys.len(),mn.chunks.len());
    let changed=new_keys.difference(&old_keys).count();
    assert!(changed>0&&changed<mn.chunks.len(),"fixture lacks real unique unchanged and changed chunks");
    // Both editing peers must receive a real Native download. A synthetic
    // fs::write seed can be owned by the hosted token's default group.
    let seed_root=scratch.path().join("seed");fs::create_dir(&seed_root).unwrap();
    fs::write(seed_root.join(NAME),&old).unwrap();
    let initial=counts.snapshot();ordinary_sync(&peer,&seed_root,&scratch.path().join("seed-state"),&auth).await;
    let upload=counts.snapshot();
    assert_eq!(difference(initial,upload),(mo.chunks.len(),mo.chunks.len(),0,0));
    ordinary_sync(&peer,&a,&sa,&auth).await;let first_download=counts.snapshot();
    assert_eq!(difference(upload,first_download),(0,0,mo.chunks.len(),mo.chunks.len()));
    ordinary_sync(&peer,&b,&sb,&auth).await;let download=counts.snapshot();
    assert_eq!(difference(first_download,download),(0,0,mo.chunks.len(),mo.chunks.len()));
    for path in [&root,&a,&b]{assert_eq!(digest(&fs::read(path.join(NAME)).unwrap()),mo.hash);}
    fs::write(a.join(NAME),&next).unwrap();
    ordinary_sync(&peer,&a,&sa,&auth).await;let edit=counts.snapshot();
    assert_eq!(difference(download,edit),(changed,changed,0,0),"ordinary localized update should send precisely the new unique chunks");
    ordinary_sync(&peer,&b,&sb,&auth).await;let convergence=counts.snapshot();
    assert_eq!(difference(edit,convergence),(0,0,changed,changed),"ordinary peer should fetch precisely the new unique chunks");
    for path in [&root,&a,&b]{assert_eq!(digest(&fs::read(path.join(NAME)).unwrap()),mn.hash);}
    let (seq,receipt_count,history)={
        let db=server.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());assert_eq!(db.entry(NAME).unwrap().hash,mn.hash);
        let receipts:i64=db.db.query_row("SELECT count(*) FROM receipts",[],|r|r.get(0)).unwrap();
        let versions=cloudsync::storage::list(&db,Some(NAME),None,10).unwrap();
        assert_eq!(receipts,2);assert_eq!(versions.len(),1);assert_eq!(versions[0].entry.hash,mo.hash);
        (db.seq().unwrap(),receipts,versions[0].clone())
    };
    let prior=client().get(peer.url(&format!("/v1/history/file?id={}",history.id))).bearer_auth(&auth)
        .send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();
    assert_eq!(prior.as_ref(),old.as_slice());
    ordinary_sync(&peer,&a,&sa,&auth).await;ordinary_sync(&peer,&b,&sb,&auth).await;
    assert_eq!(difference(convergence,counts.snapshot()),(0,0,0,0));
    {
        let db=server.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        let receipts:i64=db.db.query_row("SELECT count(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(receipts,receipt_count);
        let versions=cloudsync::storage::list(&db,Some(NAME),None,10).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].id,history.id);assert_eq!(versions[0].entry.hash,mo.hash);
    }
    for path in [&root,&a,&b]{assert_eq!(digest(&fs::read(path.join(NAME)).unwrap()),mn.hash);}
    peer.finish().await;
}

// Two independently enrolled ordinary clients, one known common baseline,
// distinct concurrent local edits. Use only normal client/server APIs. Initial
// stale-revision refusal is allowed; bounded normal retry must preserve both.
// Owned test-only diagnostic. Exact fixed categories only: no response body,
// dynamic error, URL, path, token or operation identifier is emitted.
fn two_client_conflict_category(body:&[u8])->&'static str{
    match body{
        b"stale revision"=>"stale_revision",
        b"remote history changed"=>"history_anchor_or_epoch",
        b"invalid history anchor"|b"invalid history sequence"=>"history_anchor_invalid",
        b"local server change not yet indexed"=>"local_unindexed",
        b"operation identifier reused"=>"identifier_reused",
        b"invalid mutation"|b"invalid mutation path"|b"invalid manifest"|b"invalid upload ID"=>"invalid_mutation",
        b"upload is being committed"|b"pending operation"=>"pending_operation",
        b"upload publication candidate retained; resolve before retry"=>"candidate_retained",
        b"upload stage has no qualified description; retained"|b"upload stage description absent; retain"=>"stage_description",
        b"upload stage length changed; retain"=>"stage_length",
        b"upload differs from mutation"=>"upload_mismatch",
        body if body.starts_with(b"unsupported owner or ACL")=>"owner_or_acl",
        b"managed directory must be owned by current user"|b"managed ACL not protected"|b"managed directory ACL grants another principal"=>"private_acl",
        b"ordinary restore ACL cannot be preserved"|b"ordinary restore ACL changed"=>"acl_preservation",
        b"private child qualification failed"=>"private_child_qualification",
        b"fresh server history application scope changed"|b"fresh server private history scope changed"|b"fresh server private history stage scope changed"=>"history_scope",
        b"pending history version metadata differs"=>"history_metadata",
        b"ordinary upload recovery retained unchanged prior file and pending stage"=>"ordinary_recovery_hold",
        b"retired version already exists"=>"retired_occupied",
        b"destination changed"=>"destination_changed",
        b"published content differs before ordinary acknowledgement"=>"ordinary_ack_content",
        b"workspace storage quota exceeded"|b"staging storage quota exceeded"=>"storage_quota",
        b"insufficient free space for independent upload publication"=>"publish_space",
        _=>"unknown",
    }
}
#[tokio::test]
async fn ordinary_native_two_clients_same_baseline_keep_both_conflicting_edits() {
    use std::collections::BTreeSet;
    use std::sync::Barrier;
    const A:&[u8]=b"independent ordinary client A new bytes";
    const B:&[u8]=b"independent ordinary client B distinct replacement bytes";
    let scratch=temp_root();
    let root=scratch.path().join("srv");let state=scratch.path().join("idx");
    let a=scratch.path().join("a");let sa=scratch.path().join("sa");
    let b=scratch.path().join("b");let sb=scratch.path().join("sb");
    for path in [&root,&a,&b]{fs::create_dir(path).unwrap();}
    let auth=format!("local-disposable-{}",new_id());
    let server=Server::open(&root,&state,auth.clone()).unwrap();
    let stale=Arc::new(AtomicUsize::new(0));let other=Arc::new(AtomicUsize::new(0));
    let (stale_count,other_count)=(stale.clone(),other.clone());
    let router=server.router().layer(middleware::from_fn(move |request:Request,next:Next|{
        let (stale,other)=(stale_count.clone(),other_count.clone());
        async move{
            let mutation=request.method()==axum::http::Method::POST&&matches!(request.uri().path(),"/v1/upload"|"/v1/commit");
            let class=if mutation&&request.uri().path()=="/v1/upload"{"upload"}
                else if mutation&&request.uri().path()=="/v1/commit"{"commit"}else{"other"};
            let response=next.run(request).await;
            if response.status()!=StatusCode::CONFLICT{return response;}
            let (parts,body)=response.into_parts();
            let bytes=axum::body::to_bytes(body,4096).await.expect("bounded own conflict response");
            eprintln!("OWN_NATIVE_TWO_CLIENT_409 route={} category={}",class,two_client_conflict_category(&bytes));
            if mutation&&bytes.as_ref()==b"stale revision"{stale.fetch_add(1,Ordering::SeqCst);}
            else{other.fetch_add(1,Ordering::SeqCst);}
            axum::response::Response::from_parts(parts,axum::body::Body::from(bytes))
        }
    }));
    let peer=Local::start(router).await;
    fn launch(peer:&Local, root:&Path, state:&Path, auth:&str, gate:Option<Arc<Barrier>>)
        ->JoinHandle<anyhow::Result<i64>>{
        let (root,state,url,auth)=(root.to_owned(),state.to_owned(),peer.url(""),auth.to_owned());
        tokio::task::spawn_blocking(move||{
            // Both tasks reach this start gate before any fallible open/sync.
            if let Some(g)=gate{g.wait();}
            let mut c=cloudsync::client::Client::open(&root,&state,url,auth,false)?;
            c.set_parallelism(2)?;
            c.sync_once(true)?;
            Ok(c.db.db.query_row("SELECT COUNT(*) FROM activity WHERE json_extract(entry,'$.action')='conflict'",[],|r|r.get::<_,i64>(0))?)
        })
    }
    async fn one(peer:&Local,root:&Path,state:&Path,auth:&str)->anyhow::Result<i64>{
        timeout(Duration::from_secs(45),launch(peer,root,state,auth,None))
            .await.expect("own ordinary sync timed out").expect("own ordinary client task panicked")
    }
    fn visible(root:&Path)->(BTreeSet<String>,usize){
        let mut hashes=BTreeSet::new();let mut count=0usize;
        // Only the exact ordinary visible file and its normal conflict copies.
        for item in fs::read_dir(root).unwrap(){
            let item=item.unwrap();let name=item.file_name().to_string_lossy().into_owned();
            if name==NAME||name.starts_with(&format!("{NAME}.conflict-")){
                let m=fs::symlink_metadata(item.path()).unwrap();
                assert!(m.is_file()&&m.file_attributes()&0x400==0);
                hashes.insert(digest(&fs::read(item.path()).unwrap()));count+=1;
            }
        }
        (hashes,count)
    }
    // Read-only, best-effort classification of the exact A-side fixture file.
    // Never emit a path, SID, descriptor, native error or identity. No new
    // authority, writes, retries, or substitutions for a product failure.
    #[derive(Clone,Copy)]
    enum OwnerPhase{AfterBaseline,BeforeOverlap,AfterOverlap,BeforeReconcile,AfterReconcile}
    impl OwnerPhase{
        fn label(self)->&'static str{match self{
            Self::AfterBaseline=>"after_baseline",Self::BeforeOverlap=>"before_overlap",
            Self::AfterOverlap=>"after_overlap",Self::BeforeReconcile=>"before_reconcile",
            Self::AfterReconcile=>"after_reconcile",
        }}
    }
    fn observe_a_owner(root:&Path,phase:OwnerPhase){
        use std::{ffi::c_void,os::windows::{fs::OpenOptionsExt,io::AsRawHandle},ptr::null_mut};
        use windows_sys::Win32::{
            Foundation::{CloseHandle,LocalFree,HANDLE},
            Security::{GetTokenInformation,TokenUser,TOKEN_USER,TOKEN_QUERY,PSID,IsValidSid,
                EqualSid,ACL,OWNER_SECURITY_INFORMATION,GROUP_SECURITY_INFORMATION,DACL_SECURITY_INFORMATION},
            Security::Authorization::{GetSecurityInfo,SE_FILE_OBJECT},
            Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,
                READ_CONTROL,FILE_READ_ATTRIBUTES,FILE_FLAG_OPEN_REPARSE_POINT},
            System::Threading::{GetCurrentProcess,OpenProcessToken},
        };
        struct Token(HANDLE);
        impl Drop for Token{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
        let path=root.join(NAME);
        let mut ordinary=false;let mut opened=false;let mut descriptor=false;
        let mut owner_present=false;let mut group_present=false;let mut dacl_present=false;
        let mut token_available=false;let mut owner_current=false;
        'observation:{
            if root.ancestors().any(|p|!fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.file_attributes()&0x400==0)){break 'observation;}
            if !fs::symlink_metadata(&path).is_ok_and(|m|m.is_file()&&m.file_attributes()&0x400==0){break 'observation;}
            ordinary=true;
            let Ok(file)=fs::OpenOptions::new().read(true).access_mode(READ_CONTROL|FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path) else{break 'observation;};
            unsafe{
                let mut info:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();
                if GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)==0
                    ||info.dwFileAttributes&0x410!=0||info.nNumberOfLinks!=1{break 'observation;}
                opened=true;
                let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=
                    (null_mut(),null_mut(),null_mut(),null_mut());
                let code=GetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                    &mut owner,&mut group,&mut acl,null_mut(),&mut sd);
                let _descriptor=Descriptor(sd);
                if code!=0||sd.is_null(){break 'observation;}
                descriptor=true;
                owner_present=!owner.is_null()&&IsValidSid(owner)!=0;
                group_present=!group.is_null()&&IsValidSid(group)!=0;
                dacl_present=!acl.is_null();
                let mut handle:HANDLE=null_mut();
                if OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut handle)==0{break 'observation;}
                let token=Token(handle);
                let mut len=0;
                GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut len);
                if len<std::mem::size_of::<TOKEN_USER>() as u32||len>65536{break 'observation;}
                let words=(len as usize+std::mem::size_of::<usize>()-1)/std::mem::size_of::<usize>();
                let mut data=vec![0usize;words];
                if GetTokenInformation(token.0,TokenUser,data.as_mut_ptr().cast(),len,&mut len)==0{break 'observation;}
                let user=(*(data.as_ptr() as *const TOKEN_USER)).User.Sid;
                if user.is_null()||IsValidSid(user)==0{break 'observation;}
                token_available=true;
                owner_current=owner_present&&EqualSid(owner,user)!=0;
            }
        }
        eprintln!("OWN_NATIVE_TWO_CLIENT_A_OWNER phase={} ordinary={} opened={} descriptor={} owner_present={} group_present={} dacl_present={} token_available={} owner_current={}",
            phase.label(),u8::from(ordinary),u8::from(opened),u8::from(descriptor),u8::from(owner_present),
            u8::from(group_present),u8::from(dacl_present),u8::from(token_available),u8::from(owner_current));
        assert!(owner_current,"downloaded baseline lost current-user ownership");
    }
    // Seed through an independent uploader so both contenders exercise the
    // actual client download owner and history paths, whichever loses.
    let seed=scratch.path().join("seed");fs::create_dir(&seed).unwrap();
    fs::write(seed.join(NAME),OLD).unwrap();
    one(&peer,&seed,&scratch.path().join("seed-state"),&auth).await.unwrap();
    one(&peer,&a,&sa,&auth).await.unwrap();
    one(&peer,&b,&sb,&auth).await.unwrap();
    observe_a_owner(&a,OwnerPhase::AfterBaseline);
    let old=digest(OLD);
    for dir in [&root,&a,&b]{assert_eq!(visible(dir),(BTreeSet::from([old.clone()]),1));}
    let (baseline_seq,baseline_id)={let db=server.db.lock().unwrap();let e=db.entry(NAME).unwrap();
        assert_eq!(e.hash,old);assert!(!e.object_id.is_empty());(db.seq().unwrap(),e.object_id)};
    assert_eq!(stale.load(Ordering::SeqCst),0);assert_eq!(other.load(Ordering::SeqCst),0);
    fs::write(a.join(NAME),A).unwrap();fs::write(b.join(NAME),B).unwrap();
    observe_a_owner(&a,OwnerPhase::BeforeOverlap);
    let ha=digest(A);let hb=digest(B);assert_ne!(ha,hb);
    let expected=BTreeSet::from([ha.clone(),hb.clone()]);
    let gate=Arc::new(Barrier::new(2));
    let ja=launch(&peer,&a,&sa,&auth,Some(gate.clone()));
    let jb=launch(&peer,&b,&sb,&auth,Some(gate));
    // External reviewed runner also bounds the executable if spawn_blocking
    // outlives a dropped timeout future. No worker process or real service.
    let (ra,rb)=timeout(Duration::from_secs(60),async{tokio::join!(ja,jb)})
        .await.expect("own concurrent sync timed out");
    let (ra,rb)=(ra.expect("client A task panicked"),rb.expect("client B task panicked"));
    observe_a_owner(&a,OwnerPhase::AfterOverlap);
    // Do not assume the losing client must fail or must already reconcile:
    // normal stale revision rejection or completed keep-both are both valid.
    assert!(ra.is_ok()||rb.is_ok(),"neither client completed the first pass");
    let mut failures=0;
    for result in [&ra,&rb]{if let Err(error)=result{
        failures+=1;
        // The normal indexed client aggregates reconcile failures by path.
        // Require exactly this failing client's one typed ordinary path cause.
        let batch=error.downcast_ref::<cloudsync::client::SyncFailures>().expect("initial refusal lacked typed reconcile failures");
        let mut causes=batch.errors();
        let (path,cause)=causes.next().expect("initial refusal lacked a reconcile cause");
        assert_eq!(path,NAME);
        assert!(causes.next().is_none(),"initial refusal included an unrelated reconcile failure");
        let http=cause.downcast_ref::<reqwest::Error>().expect("initial refusal was not a native HTTP status error");
        assert_eq!(http.status().map(|status|status.as_u16()),Some(409));
        assert!(http.url().is_some_and(|url|url.scheme()=="http"&&url.host_str()==Some("127.0.0.1")
            &&url.port_or_known_default()==Some(peer.addr.port())&&url.query().is_none()&&url.fragment().is_none()
            &&matches!(url.path(),"/v1/upload"|"/v1/commit")));
    }}
    assert_eq!(other.load(Ordering::SeqCst),0,"non-stale conflict response");
    assert_eq!(stale.load(Ordering::SeqCst),failures,"every error must have actual stale revision reply");
    let mut retained=visible(&root).0;
    retained.extend(visible(&a).0);retained.extend(visible(&b).0);
    assert!(expected.is_subset(&retained),"an independent local version was lost during first overlap");
    let mut activity=ra.as_ref().copied().unwrap_or(0)+rb.as_ref().copied().unwrap_or(0);
    // Bound ordinary retries and require eventual keep-both; never inject a
    // fake mutation, bypass permission, or replace a product refusal.
    for _ in 0..2{
        observe_a_owner(&a,OwnerPhase::BeforeReconcile);
        activity+=one(&peer,&a,&sa,&auth).await.unwrap();
        observe_a_owner(&a,OwnerPhase::AfterReconcile);
        activity+=one(&peer,&b,&sb,&auth).await.unwrap();
    }
    for dir in [&root,&a,&b]{assert_eq!(visible(dir),(expected.clone(),2),"exactly one visible file per conflicting version must remain");}
    assert!(activity>0,"normal conflict copy not reflected in client activity");
    assert_eq!(stale.load(Ordering::SeqCst),failures,"unexpected retry refusal");assert_eq!(other.load(Ordering::SeqCst),0);
    let (history,seq,receipt_count,physical_ids)={
        let db=server.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
        let seq=db.seq().unwrap();assert!(seq>baseline_seq);
        let mut files=Vec::new();
        for item in fs::read_dir(&root).unwrap(){let item=item.unwrap();let name=item.file_name().to_string_lossy().into_owned();
            if name==NAME||name.starts_with(&format!("{NAME}.conflict-")){files.push(name);}
        }
        assert_eq!(files.len(),2);assert!(files.iter().any(|name|name==NAME));
        let receipts:Vec<(String,String,String)>=db.db.prepare("SELECT id,mutation,entry FROM receipts ORDER BY id").unwrap()
            .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let mut ids=BTreeSet::new();let mut physical_ids=std::collections::BTreeMap::new();let mut distinct_physical_ids=BTreeSet::new();
        for name in files{
            let path=root.join(&name);let md=fs::symlink_metadata(&path).unwrap();assert!(md.is_file()&&md.file_attributes()&0x400==0);let physical=identity(&path);assert!(distinct_physical_ids.insert(physical.clone()));assert!(physical_ids.insert(name.clone(),physical).is_none());let bytes=fs::read(&path).unwrap();let e=db.entry(&name).unwrap();
            assert_eq!(e.kind,"file");assert_eq!(e.hash,digest(&bytes));assert_eq!(e.size,bytes.len() as u64);
            assert!(!e.object_id.is_empty());assert!(ids.insert(e.object_id.clone()));
            if name==NAME{assert_eq!(e.object_id,baseline_id);}
            let mut matched=0;
            for (id,mutation,entry) in &receipts{
                // A new file's receipt also records the stage that was published.
                let raw:serde_json::Value=serde_json::from_str(mutation).unwrap();
                let m:Mutation=serde_json::from_value(raw.pointer("/server_create_single_stage_v2/mutation").unwrap_or(&raw).clone()).unwrap();
                let ack:Entry=serde_json::from_str(entry).unwrap();
                if m.path==name&&ack.object_id==e.object_id&&ack.revision==e.revision{
                    assert_eq!(id,&m.id);assert!(m.entry.same(&e));assert_eq!(ack,e.wire());
                    assert_eq!(db.receipt(&m).unwrap(),Some(ack));matched+=1;
                }
            }
            assert_eq!(matched,1,"final version requires exactly one verified ordinary write receipt");
        }
        assert_eq!(ids.len(),2);assert_eq!(distinct_physical_ids.len(),2);
        let versions=cloudsync::storage::list(&db,Some(NAME),None,10).unwrap();
        let history=versions.into_iter().find(|v|v.entry.hash==old).expect("common old baseline history missing");
        (history,seq,receipts.len(),physical_ids)
    };
    let prior=client().get(peer.url(&format!("/v1/history/file?id={}",history.id))).bearer_auth(&auth)
        .send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();
    assert_eq!(prior.as_ref(),OLD);
    one(&peer,&a,&sa,&auth).await.unwrap();one(&peer,&b,&sb,&auth).await.unwrap();
    for dir in [&root,&a,&b]{assert_eq!(visible(dir),(expected.clone(),2));}
    for (name,id) in physical_ids{let path=root.join(name);let md=fs::symlink_metadata(&path).unwrap();assert!(md.is_file()&&md.file_attributes()&0x400==0);assert_eq!(identity(&path),id);}
    {let db=server.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);
        let n:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|row|row.get(0)).unwrap();
        assert_eq!(n,receipt_count as i64);assert!(db.pending().unwrap().is_none());}
    peer.finish().await;
}