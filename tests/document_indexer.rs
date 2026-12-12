use axum::{body::Body, http::{Request, StatusCode}, Router, Json, routing::{get, post}};
use cloudsync::server::Server;
use serde_json::json;
use tower::ServiceExt;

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
    let sidecar = Router::new()
        .route("/api/cloud-export/document", get(move || {
            let hash = document_hash.clone();
            async move { Json(json!({"hash":hash,"page":{"content":"report","offset":0}})) }
        }))
        .route("/api/cloud-export/search", post(move || {
            let hit = hit.clone(); let wrong = wrong.clone();
            async move { Json(json!({"hits":[hit, wrong]})) }
        }))
        .route("/api/cloud-export/thumbnail", get(|| async {
            ([("content-type", "image/png")], b"\x89PNG\r\n\x1a\n".as_slice())
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, sidecar).await.unwrap() });
    let app = server.with_document_indexer(&url, "a".repeat(24)).unwrap().router();
    let request = |modified: &str, authorized: bool| {
        let mut b = Request::builder().uri(format!("/v1/thumbnail?path=report.txt&modified={modified}&size={}",e.size));
        if authorized { b = b.header("authorization", format!("Bearer {token}")); }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(app.clone().oneshot(request(&modified, false)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(app.clone().oneshot(request("0", true)).await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(app.clone().oneshot(request(&modified, true)).await.unwrap().status(), StatusCode::OK);
    let response = app.clone().oneshot(Request::builder().uri(format!("/v1/index/document?path=report.txt&modified={modified}&size={}&offset=0&limit=20",e.size))
        .header("authorization",format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();
    let page:serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["content"],"report");
    let response = app.clone().oneshot(Request::builder().uri(format!("/v1/thumbnail?path=report.txt&modified=0&size={}&hash={}",e.size,e.hash))
        .header("authorization",format!("Bearer {token}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let response = app.oneshot(Request::builder().method("POST").uri("/v1/index/search")
        .header("authorization",format!("Bearer {token}")).header("content-type","application/json")
        .body(Body::from(r#"{"query":"report"}"#)).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(),1024*1024).await.unwrap();
    let value:serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["hits"].as_array().unwrap().len(),1);
    task.abort();
}
