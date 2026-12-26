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
