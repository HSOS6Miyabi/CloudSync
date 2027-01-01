use axum::{body::Body, http::{Request, StatusCode}, Router, Json, routing::{get, post}};
use cloudsync::server::Server;
use serde_json::json;
use tower::ServiceExt;
use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}};

#[test]
fn document_routes_require_authentication_and_current_version() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("files");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("report.txt"), b"report").unwrap();
    let token = "cloudsync-integration-token";
    let server = Server::open(&root, &directory.path().join("state"), token.into()).unwrap();
    cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime().unwrap(), async move {
    let e = server.db.lock().unwrap().entry("report.txt").unwrap();
    let hash = e.hash.clone();
    let modified = e.modified.to_string();
    let hit = json!({"path":"report.txt","modified":modified,"size":e.size,"hash":hash,
        "title":"report.txt","extension":"txt","text":"report","snippet":"report","chunk_index":0,"score":1.0});
    let wrong = json!({"path":"missing.txt","modified":modified,"size":e.size,"hash":hash,
        "title":"missing.txt","extension":"txt","text":"missing","snippet":"missing","chunk_index":0,"score":1.0});
    let document_hash = e.hash.clone();
    let thumb_calls=Arc::new(AtomicUsize::new(0));let sidecar_calls=thumb_calls.clone();
    let thumb_refuse=Arc::new(AtomicBool::new(false));let sidecar_refuse=thumb_refuse.clone();
    let hold=Arc::new(AtomicBool::new(false));let sidecar_hold=hold.clone();
    let arrivals=Arc::new(tokio::sync::Semaphore::new(0));let sidecar_arrivals=arrivals.clone();
    let releases=Arc::new(tokio::sync::Semaphore::new(0));let sidecar_releases=releases.clone();
    let sidecar = Router::new()
        .route("/api/cloud-export/document", get(move || {
            let hash = document_hash.clone();
            async move { Json(json!({"hash":hash,"page":{"content":"report","offset":0}})) }
        }))
        .route("/api/cloud-export/search", post(move || {
            let hit = hit.clone(); let wrong = wrong.clone();
            async move { Json(json!({"hits":[hit, wrong]})) }
        }))
        .route("/api/cloud-export/thumbnail", get(move |axum::extract::Query(q):axum::extract::Query<std::collections::HashMap<String,String>>| {
            let calls=sidecar_calls.clone();let refuse=sidecar_refuse.clone();let hold=sidecar_hold.clone();let arrivals=sidecar_arrivals.clone();let releases=sidecar_releases.clone();async move {
            calls.fetch_add(1,Ordering::SeqCst);
            if hold.load(Ordering::SeqCst){arrivals.add_permits(1);releases.acquire().await.unwrap().forget();}
            // Strict legacy sidecar: unknown fields (including max_edge) are errors.
            if q.len()!=4 || !["workspace","path","modified","size"].iter().all(|k|q.contains_key(*k)) || refuse.load(Ordering::SeqCst) {
                return axum::response::IntoResponse::into_response(StatusCode::BAD_REQUEST);
            }
            let img=image::RgbImage::from_fn(256,144,|x,y|image::Rgb([x as u8,y as u8,80]));
            let mut bytes=Vec::new();
            image::ImageEncoder::write_image(image::codecs::png::PngEncoder::new(&mut bytes),img.as_raw(),256,144,image::ExtendedColorType::Rgb8).unwrap();
            axum::response::IntoResponse::into_response(([("content-type","image/png")],bytes))
        }}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(cloudsync::listener::low_latency(listener), sidecar).await.unwrap() });
    let app = server.with_document_indexer(&url, "a".repeat(24)).unwrap().router();
    let request = |modified: &str, authorized: bool| {
        let mut b = Request::builder().uri(format!("/v1/thumbnail?path=report.txt&modified={modified}&size={}&max_edge=128",e.size));
        if authorized { b = b.header("authorization", format!("Bearer {token}")); }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(app.clone().oneshot(request(&modified, false)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(app.clone().oneshot(request("0", true)).await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(thumb_calls.load(Ordering::SeqCst),0);
    let response=app.clone().oneshot(request(&modified,true)).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let body=axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();
    let decoded=image::load_from_memory(&body).unwrap();
    assert_eq!((decoded.width(),decoded.height()),(128,72));
    assert_eq!(thumb_calls.load(Ordering::SeqCst),1);
    // Real sidecar refusal is not a capability negotiation and not retried.
    thumb_refuse.store(true,Ordering::SeqCst);
    assert_eq!(app.clone().oneshot(request(&modified,true)).await.unwrap().status(),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(thumb_calls.load(Ordering::SeqCst),2);
    thumb_refuse.store(false,Ordering::SeqCst);
    let response = app.clone().oneshot(Request::builder().uri(format!("/v1/index/document?path=report.txt&modified={modified}&size={}&offset=0&limit=20",e.size))
        .header("authorization",format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();
    let page:serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["content"],"report");
    let response = app.clone().oneshot(Request::builder().uri(format!("/v1/thumbnail?path=report.txt&modified=0&size={}&hash={}&max_edge=128",e.size,e.hash))
        .header("authorization",format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(thumb_calls.load(Ordering::SeqCst),3);
    // Deterministic admission boundary: two actual local thumbnail calls are
    // held inside the owned sidecar. A third request cannot reach the sidecar
    // (or collect its body), and a later retry succeeds after both release.
    hold.store(true,Ordering::SeqCst);let before=thumb_calls.load(Ordering::SeqCst);
    let first=tokio::spawn(app.clone().oneshot(request(&modified,true)));
    let second=tokio::spawn(app.clone().oneshot(request(&modified,true)));
    tokio::time::timeout(std::time::Duration::from_secs(5),arrivals.acquire_many(2)).await.expect("both sidecar calls must arrive").unwrap().forget();
    assert_eq!(thumb_calls.load(Ordering::SeqCst),before+2);
    let overload=tokio::time::timeout(std::time::Duration::from_secs(5),app.clone().oneshot(request(&modified,true))).await.expect("overload must not queue behind sidecar").unwrap();
    assert_eq!(overload.status(),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(thumb_calls.load(Ordering::SeqCst),before+2,"overload must cause zero extra sidecar requests");
    hold.store(false,Ordering::SeqCst);releases.add_permits(2);
    for held in [first,second]{
        let response=tokio::time::timeout(std::time::Duration::from_secs(5),held).await.expect("release must finish admitted request").unwrap().unwrap();
        assert_eq!(response.status(),StatusCode::OK);let body=axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();let decoded=image::load_from_memory(&body).unwrap();assert_eq!((decoded.width(),decoded.height()),(128,72));
    }
    let retry=app.clone().oneshot(request(&modified,true)).await.unwrap();assert_eq!(retry.status(),StatusCode::OK);let body=axum::body::to_bytes(retry.into_body(),1024*1024).await.unwrap();let decoded=image::load_from_memory(&body).unwrap();assert_eq!((decoded.width(),decoded.height()),(128,72));
    assert_eq!(thumb_calls.load(Ordering::SeqCst),before+3);
    println!("LOCAL_THUMBNAIL_ADMISSION_PASS held=2 overload_status=503 extra_overload_sidecar_calls=0 retry=1 dimensions=128x72");
    let response = app.oneshot(Request::builder().method("POST").uri("/v1/index/search")
        .header("authorization",format!("Bearer {token}")).header("content-type","application/json")
        .body(Body::from(r#"{"query":"report"}"#)).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();
    let value:serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["hits"].as_array().unwrap().len(),1);
    task.abort();
    });
}

// Explicitly opt-in: the four known synthetic reference files are provided by
// the qualified runner, never fetched or rendered by this test. This is actual
// product HTTP routing and metadata gating, not a native renderer acceptance.
#[cfg(windows)]
#[tokio::test]
#[ignore = "requires the four exact owned PDF/MP4 synthetic reference files"]
async fn resident_pdf_mp4_reference_thumbnail_route_denies_physical_replacement() {
    use axum::response::IntoResponse;
    use protocol_digest::{Digest,Sha256};
    use std::{collections::{BTreeMap,HashMap},io::Read,time::Duration};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    fn pinned(var:&str,len:usize,hash:&str)->Vec<u8>{
        let path=std::path::PathBuf::from(std::env::var_os(var).expect("owned reference required"));
        let m=std::fs::symlink_metadata(&path).unwrap();
        use std::os::windows::fs::MetadataExt;
        assert!(m.is_file()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0&&m.len()==len as u64);
        let mut bytes=Vec::new();std::fs::File::open(path).unwrap().take(len as u64+1).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(),len);assert_eq!(::hex::encode(Sha256::digest(&bytes)),hash);bytes
    }
    let fixtures=[
        ("owned-pattern.pdf",pinned("CLOUDSYNC_REFERENCE_PDF",548,"2e1e39e3a17f5faeec16d04a3852ec9ee3cdd6f7f97f5d4e396b122a5f5a6350"),pinned("CLOUDSYNC_REFERENCE_PDF_PNG",788,"6066c3e7142fa84ef570e702cba9fbebd7c56de48a7bb3d416286635761cc687"),(254,205),(128,103)),
        ("owned-pattern.mp4",pinned("CLOUDSYNC_REFERENCE_MP4",33020,"90cc8d5726acab5a634ac357f6a7e2aca25aeb3b188084c96c9225d5da5f6021"),pinned("CLOUDSYNC_REFERENCE_MP4_PNG",17040,"4f3f7d68b036c7b2aff345fd1df02af6adaccb21880e0816ed6996e0e9198683"),(256,144),(128,72)),
    ];
    let directory=tempfile::tempdir().unwrap();let root=directory.path().join("files");std::fs::create_dir(&root).unwrap();
    for (name,source,_,_,_) in &fixtures{std::fs::write(root.join(name),source).unwrap();}
    let token="owned-reference-route-token";let indexer_token="owned-reference-indexer-token";
    let server=Server::open(&root,&directory.path().join("state"),token.into()).unwrap();
    let (db,w)=(server.db.clone(),server.w.clone());
    let mut records=BTreeMap::new();
    for (name,source,png,_,_) in &fixtures{
        let e=db.lock().unwrap().entry(name).unwrap();assert_eq!(e.hash,blake3::hash(source).to_hex().to_string());assert!(!e.file_key.is_empty());
        records.insert((*name).to_owned(),(e,png.clone()));
    }
    let records=Arc::new(records);let sidecar_records=records.clone();let sidecar_root=w.root.to_str().unwrap().to_owned();
    let calls=Arc::new(AtomicUsize::new(0));let sc=calls.clone();let hold=Arc::new(AtomicBool::new(false));let sh=hold.clone();
    let arrived=Arc::new(tokio::sync::Semaphore::new(0));let sa=arrived.clone();let release=Arc::new(tokio::sync::Semaphore::new(0));let sr=release.clone();
    let sidecar=Router::new().route("/api/cloud-export/thumbnail",get(move|headers:axum::http::HeaderMap,axum::extract::Query(q):axum::extract::Query<HashMap<String,String>>|{
        let (records,root,calls,hold,arrived,release)=(sidecar_records.clone(),sidecar_root.clone(),sc.clone(),sh.clone(),sa.clone(),sr.clone());
        async move{
            calls.fetch_add(1,Ordering::SeqCst);
            if headers.get("authorization").and_then(|v|v.to_str().ok())!=Some("Bearer owned-reference-indexer-token")||q.len()!=4||q.get("workspace")!=Some(&root){return StatusCode::BAD_REQUEST.into_response()}
            let Some((entry,png))=q.get("path").and_then(|name|records.get(name))else{return StatusCode::NOT_FOUND.into_response()};
            if q.get("modified")!=Some(&entry.modified.to_string())||q.get("size")!=Some(&entry.size.to_string()){return StatusCode::CONFLICT.into_response()}
            if hold.load(Ordering::SeqCst){arrived.add_permits(1);release.acquire().await.unwrap().forget();}
            ([("content-type","image/png")],png.clone()).into_response()
        }
    }));
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let url=format!("http://{}",listener.local_addr().unwrap());
    let task=tokio::spawn(async move{axum::serve(cloudsync::listener::low_latency(listener),sidecar).await.unwrap()});
    let app=server.with_document_indexer(&url,indexer_token.into()).unwrap().router();
    let request=|name:&str,edge:u32,authorized:bool|{
        let e=&records[name].0;let mut r=Request::builder().uri(format!("/v1/thumbnail?path={name}&modified={}&size={}&hash={}&max_edge={edge}",e.modified,e.size,e.hash));
        if authorized{r=r.header("authorization",format!("Bearer {token}"));}r.body(Body::empty()).unwrap()
    };
    for (name,source,png,full_dims,small_dims) in &fixtures{
        let initial=calls.load(Ordering::SeqCst);
        assert_eq!(app.clone().oneshot(request(name,256,false)).await.unwrap().status(),StatusCode::UNAUTHORIZED);assert_eq!(calls.load(Ordering::SeqCst),initial);
        let reference=image::load_from_memory(png).unwrap();assert_eq!((reference.width(),reference.height()),*full_dims);
        for (edge,dims) in [(256,*full_dims),(128,*small_dims)]{
            let response=app.clone().oneshot(request(name,edge,true)).await.unwrap();assert_eq!(response.status(),StatusCode::OK);
            assert_eq!(response.headers().get("x-cloudsync-thumbnail-source").unwrap(),"local");assert_eq!(response.headers().get("content-type").unwrap(),"image/png");
            assert_eq!(response.headers().get("cache-control").unwrap(),"private, no-store");
            let bytes=axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();let actual=image::load_from_memory(&bytes).unwrap();assert_eq!((actual.width(),actual.height()),dims);
            let expected=if edge==256{reference.clone()}else{reference.resize(edge,edge,image::imageops::FilterType::Lanczos3)};
            assert_eq!(actual.to_rgba8().as_raw(),expected.to_rgba8().as_raw(),"normalized reference pixels");
        }
        assert_eq!(calls.load(Ordering::SeqCst),initial+2);
        let old=&records[*name].0;let path=root.join(name);let before=std::fs::metadata(&path).unwrap();
        let backup=directory.path().join(format!("previous-{name}"));let replacement=directory.path().join(format!("replacement-{name}"));
        std::fs::write(&replacement,source).unwrap();std::fs::File::options().write(true).open(&replacement).unwrap().set_times(std::fs::FileTimes::new().set_modified(before.modified().unwrap())).unwrap();
        hold.store(true,Ordering::SeqCst);let pending=tokio::spawn(app.clone().oneshot(request(name,256,true)));
        tokio::time::timeout(Duration::from_secs(5),arrived.acquire()).await.unwrap().unwrap().forget();
        // Same bytes, size and mtime but distinct physical file, while the
        // existing allowed sidecar call is in flight. No observer update.
        std::fs::rename(&path,&backup).unwrap();std::fs::rename(&replacement,&path).unwrap();
        let observed=w.inspect(name,None,true).unwrap();assert_eq!(observed.hash,old.hash);assert_eq!(observed.size,old.size);assert_eq!(observed.modified,old.modified);assert_ne!(observed.file_key,old.file_key);
        assert_eq!(db.lock().unwrap().entry(name).unwrap(),*old);
        hold.store(false,Ordering::SeqCst);release.add_permits(1);
        let response=tokio::time::timeout(Duration::from_secs(5),pending).await.unwrap().unwrap().unwrap();assert_eq!(response.status(),StatusCode::CONFLICT);assert!(response.headers().get("x-cloudsync-thumbnail-source").is_none());
        assert_eq!(calls.load(Ordering::SeqCst),initial+3);
        let response=app.clone().oneshot(request(name,256,true)).await.unwrap();assert_eq!(response.status(),StatusCode::CONFLICT);assert_eq!(calls.load(Ordering::SeqCst),initial+3,"stale physical source must not reach sidecar");
        println!("OWNED_REFERENCE_ROUTE_ITEM path={name} full={}x{} reduced={}x{} source=local same_bytes_mtime_replacement=409 stale_extra_calls=0",full_dims.0,full_dims.1,small_dims.0,small_dims.1);
    }
    assert_eq!(calls.load(Ordering::SeqCst),6);task.abort();
    println!("OWNED_REFERENCE_ROUTE_PASS pdf_mp4=2 local_positive=4 physical_replacement_denied=4 sidecar_calls=6 real_renderer=0");
}

#[cfg(windows)]
mod iocp_pipe_v2_tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

    fn create_pipe(seed: u64, max_instances: usize) -> (String, String, NamedPipeServer) {
        let nonce = format!("{:016x}{:016x}", std::process::id() as u64, seed);
        let pipe_name = format!(r"\\.\pipe\di-cloudsync-{nonce}");
        let endpoint = format!("{}/{}", std::process::id(), nonce);
        let server = ServerOptions::new()
            .pipe_mode(PipeMode::Byte)
            .first_pipe_instance(true)
            .max_instances(max_instances)
            .reject_remote_clients(true)
            .create(&pipe_name)
            .unwrap();
        (endpoint, pipe_name, server)
    }

    async fn read_req(pipe: &mut NamedPipeServer) -> (u64, serde_json::Value) {
        let mut size = [0u8; 4];
        pipe.read_exact(&mut size).await.unwrap();
        let mut buf = vec![0u8; u32::from_le_bytes(size) as usize];
        pipe.read_exact(&mut buf).await.unwrap();
        let id = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let json: serde_json::Value = serde_json::from_slice(&buf[8..]).unwrap();
        (id, json)
    }

    async fn write_resp(pipe: &mut NamedPipeServer, id: u64, status: u16, mime: u8, body: &[u8]) {
        let mut frame = Vec::with_capacity(11 + body.len());
        frame.extend_from_slice(&id.to_le_bytes());
        frame.extend_from_slice(&status.to_le_bytes());
        frame.push(mime);
        frame.extend_from_slice(body);
        pipe.write_all(&u32::try_from(frame.len()).unwrap().to_le_bytes())
            .await
            .unwrap();
        pipe.write_all(&frame).await.unwrap();
        pipe.flush().await.unwrap();
    }

    fn test_workspace() -> (tempfile::TempDir, Server, String, String, u64) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("files");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("report.txt"), b"report").unwrap();
        let token = "cloudsync-iocp-v2-test-token";
        let server = Server::open(&root, &dir.path().join("state"), token.into()).unwrap();
        let e = server.db.lock().unwrap().entry("report.txt").unwrap();
        (dir, server, token.to_owned(), e.hash, e.size)
    }

    #[test]
    fn pipe_v2_rejects_bad_endpoint_wrong_pid_and_multi_instance() {
        let (_dir1, server1, _token1, _hash1, _size1) = test_workspace();
        let (_dir2, server2, _token2, _hash2, _size2) = test_workspace();
        let (_dir3, server3, _token3, _hash3, _size3) = test_workspace();
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime().unwrap(), async move {
            assert!(server1.with_document_indexer_iocp("0/0123456789abcdef0123456789abcdef").is_err());

            let (_endpoint, _name, mut pipe) = create_pipe(0x101, 2);
            let nonce = format!("{:016x}{:016x}", std::process::id() as u64, 0x101u64);
            let bad_instance = format!("{}/{}", std::process::id(), nonce);
            let accept = tokio::spawn(async move {
                let _ = pipe.connect().await;
                pipe
            });
            assert!(server2.with_document_indexer_iocp(&bad_instance).is_err());
            drop(accept);

            let (_endpoint, _name, mut pipe) = create_pipe(0x102, 1);
            let nonce = format!("{:016x}{:016x}", std::process::id() as u64, 0x102u64);
            let wrong_pid = format!("{}/{}", std::process::id().wrapping_add(1).max(1), nonce);
            let accept = tokio::spawn(async move {
                let _ = pipe.connect().await;
                pipe
            });
            assert!(server3.with_document_indexer_iocp(&wrong_pid).is_err());
            drop(accept);
        });
    }

    #[test]
    fn pipe_v2_roundtrip_and_exit_drain_deliver_last_response() {
        let (_dir, server, token, hash, size) = test_workspace();
        let modified = server.db.lock().unwrap().entry("report.txt").unwrap().modified.to_string();
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime().unwrap(), async move {
            let (endpoint, _name, mut pipe) = create_pipe(0x201, 1);
            let parent = tokio::spawn(async move {
                pipe.connect().await.unwrap();
                let (id, req) = read_req(&mut pipe).await;
                assert_eq!(req["operation"], "document");
                let payload = serde_json::to_vec(&json!({"hash": hash, "page": {"content": "report", "offset": 0}})).unwrap();
                write_resp(&mut pipe, id, 200, 1, &payload).await;
                // Closing the server handle (unlike DisconnectNamedPipe) lets the
                // client drain the already-written final reply before seeing EOF.
                drop(pipe);
            });
            let app = server.with_document_indexer_iocp(&endpoint).unwrap().router();
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                app.oneshot(
                    Request::builder()
                        .uri(format!("/v1/index/document?path=report.txt&modified={modified}&size={size}&offset=0&limit=20"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(page["content"], "report");
            parent.await.unwrap();
        });
    }

    #[test]
    fn pipe_v2_broken_pipe_fails_promptly_without_hanging() {
        let (_dir, server, token, _hash, size) = test_workspace();
        let modified = server.db.lock().unwrap().entry("report.txt").unwrap().modified.to_string();
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime().unwrap(), async move {
            let (endpoint, _name, mut pipe) = create_pipe(0x301, 1);
            let parent = tokio::spawn(async move {
                pipe.connect().await.unwrap();
                let (_id, req) = read_req(&mut pipe).await;
                assert_eq!(req["operation"], "document");
                drop(pipe);
            });
            let app = server.with_document_indexer_iocp(&endpoint).unwrap().router();
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                app.oneshot(
                    Request::builder()
                        .uri(format!("/v1/index/document?path=report.txt&modified={modified}&size={size}&offset=0&limit=20"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            parent.await.unwrap();
        });
    }

    #[test]
    fn pipe_v2_cancelled_inflight_request_drains_late_reply_and_keeps_session_usable() {
        let (_dir, server, token, hash, size) = test_workspace();
        let modified = server.db.lock().unwrap().entry("report.txt").unwrap().modified.to_string();
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime().unwrap(), async move {
            let (endpoint, _name, mut pipe) = create_pipe(0x401, 1);
            let (got_first_tx, got_first_rx) = tokio::sync::oneshot::channel();
            let (release_first_tx, release_first_rx) = tokio::sync::oneshot::channel();
            let parent = tokio::spawn(async move {
                pipe.connect().await.unwrap();
                let (first_id, req1) = read_req(&mut pipe).await;
                assert_eq!(req1["operation"], "document");
                got_first_tx.send(()).unwrap();
                release_first_rx.await.unwrap();
                let payload = serde_json::to_vec(&json!({"hash": hash, "page": {"content": "late", "offset": 0}})).unwrap();
                write_resp(&mut pipe, first_id, 200, 1, &payload).await;
                let (second_id, req2) = read_req(&mut pipe).await;
                assert_eq!(req2["operation"], "document");
                let payload2 = serde_json::to_vec(&json!({"hash": hash, "page": {"content": "after-cancel", "offset": 0}})).unwrap();
                write_resp(&mut pipe, second_id, 200, 1, &payload2).await;
            });
            let app = server.with_document_indexer_iocp(&endpoint).unwrap().router();
            let make_req = || {
                Request::builder()
                    .uri(format!("/v1/index/document?path=report.txt&modified={modified}&size={size}&offset=0&limit=20"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap()
            };
            let first = tokio::spawn(app.clone().oneshot(make_req()));
            tokio::time::timeout(Duration::from_secs(5), got_first_rx).await.unwrap().unwrap();
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            release_first_tx.send(()).unwrap();
            let second = tokio::time::timeout(Duration::from_secs(5), app.oneshot(make_req()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(second.status(), StatusCode::OK);
            let body = axum::body::to_bytes(second.into_body(), 1024 * 1024).await.unwrap();
            let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(page["content"], "after-cancel");
            parent.await.unwrap();
        });
    }
}
