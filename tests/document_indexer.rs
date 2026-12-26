use axum::{body::Body, http::{Request, StatusCode}, Router, Json, routing::{get, post}};
use cloudsync::server::Server;
use serde_json::json;
use tower::ServiceExt;
use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}};

#[tokio::test]
async fn document_routes_require_authentication_and_current_version() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("files");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("report.txt"), b"report").unwrap();
    let token = "cloudsync-integration-token";
    let server = Server::open(&root, &directory.path().join("state"), token.into()).unwrap();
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
    let task = tokio::spawn(async move { axum::serve(listener, sidecar).await.unwrap() });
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
}

// Explicitly opt-in: the four known synthetic reference files are provided by
// the qualified runner, never fetched or rendered by this test. This is actual
// product HTTP routing and metadata gating, not a native renderer acceptance.
#[cfg(windows)]
#[tokio::test]
#[ignore = "requires the four exact owned PDF/MP4 synthetic reference files"]
async fn resident_pdf_mp4_reference_thumbnail_route_denies_physical_replacement() {
    use axum::response::IntoResponse;
    use sha2::{Digest,Sha256};
    use std::{collections::{BTreeMap,HashMap},io::Read,time::Duration};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    fn pinned(var:&str,len:usize,hash:&str)->Vec<u8>{
        let path=std::path::PathBuf::from(std::env::var_os(var).expect("owned reference required"));
        let m=std::fs::symlink_metadata(&path).unwrap();
        use std::os::windows::fs::MetadataExt;
        assert!(m.is_file()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0&&m.len()==len as u64);
        let mut bytes=Vec::new();std::fs::File::open(path).unwrap().take(len as u64+1).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(),len);assert_eq!(format!("{:x}",Sha256::digest(&bytes)),hash);bytes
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
    let task=tokio::spawn(async move{axum::serve(listener,sidecar).await.unwrap()});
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
