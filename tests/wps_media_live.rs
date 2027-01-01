//! Opt-in live end-to-end check: CloudSync `/v1/thumbnail` cloud-first and
//! `/v1/wps/properties` against the real WPS cloud service.
//!
//! Set `WPS365_LIVE_COOKIE_FILE` to a private file holding a WPS Cookie header.
//! Optional: `WPS365_LIVE_THUMBNAIL_FILE` (default 512339766031),
//! `WPS365_LIVE_THUMBNAIL_GROUP` (default 2522670793).
//! Without the env var the test is a no-op; no cookie is ever written to the repo.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use cloudsync::server::Server;
use serde_json::Value;
use tower::ServiceExt;

const TOKEN: &str = "cloudsync-wps-media-live-token";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_cloudsync_thumbnail_cloud_first_and_properties_without_download() {
    let Some(cookie_file) = std::env::var_os("WPS365_LIVE_COOKIE_FILE") else {
        eprintln!("skipping live CloudSync WPS media test: WPS365_LIVE_COOKIE_FILE is not set");
        return;
    };
    let cookie = std::fs::read_to_string(&cookie_file).expect("read WPS live cookie file").trim().to_owned();
    assert!(!cookie.is_empty(), "WPS live cookie file is empty");
    let file_id: i64 = std::env::var("WPS365_LIVE_THUMBNAIL_FILE").ok().and_then(|v| v.parse().ok()).unwrap_or(512_339_766_031);
    let group_id: i64 = std::env::var("WPS365_LIVE_THUMBNAIL_GROUP").ok().and_then(|v| v.parse().ok()).unwrap_or(2_522_670_793);

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("files");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("live.jpg"), b"cloudsync live cloud thumbnail mapping target").unwrap();
    let state = directory.path().join("state");
    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let entry = server.db.lock().unwrap().entry("live.jpg").unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let conn = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
    conn.execute("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID", []).unwrap();
    let row = serde_json::json!({
        "kind":"file","hash":entry.hash,"size":entry.size,"group_id":group_id,"remote_id":file_id,
        "fver":1,"remote_size":entry.size,"fsha":"live-probe-mapping"
    });
    conn.execute("INSERT INTO wps_base(path,data) VALUES('live.jpg',?1)", [row.to_string()]).unwrap();
    drop(conn);

    let storage = directory.path().join("wps.json");
    let config = serde_json::json!({
        "backend":"wps",
        "processor_family":"cloudsync",
        "options":{
            "cookie":cookie,
            "thumbnail_policy":"cloud_first",
            "cloud_thumbnail_max_bytes":"4194304"
        },
        "credentials":{}
    });
    std::fs::write(&storage, config.to_string()).unwrap();
    let server = tokio::task::spawn_blocking(move || server.with_wps_cloud_media(&storage).unwrap()).await.unwrap();
    let app = server.router();

    let thumb_uri = format!(
        "/v1/thumbnail?path=live.jpg&modified={}&size={}&hash={}&max_edge=64",
        entry.modified, entry.size, entry.hash
    );
    let response = app
        .clone()
        .oneshot(Request::builder().uri(&thumb_uri).header("authorization", format!("Bearer {TOKEN}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "live cloud-first thumbnail should succeed");
    assert_eq!(response.headers().get("x-cloudsync-thumbnail-source").and_then(|v| v.to_str().ok()), Some("cloud"));
    assert_eq!(response.headers().get("content-type").and_then(|v| v.to_str().ok()), Some("image/jpeg"));
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
    assert!(bytes.starts_with(&[0xFF, 0xD8, 0xFF]));
    let info = wps365_sdk::cloud_media::validate_thumbnail_bytes(&bytes, 64).expect("validated live cloud thumbnail");
    assert!(info.width <= 64 && info.height <= 64, "WPS must honour max_edge=64: {}x{}", info.width, info.height);
    eprintln!("live CloudSync /v1/thumbnail cloud_first ok: {}x{} {} bytes source=cloud", info.width, info.height, bytes.len());

    let props_uri = format!("/v1/wps/properties?path=live.jpg&modified={}&size={}&hash={}", entry.modified, entry.size, entry.hash);
    let response = app
        .oneshot(Request::builder().uri(&props_uri).header("authorization", format!("Bearer {TOKEN}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "live cloud properties should succeed");
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let props: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(props["file_id"], file_id);
    assert_eq!(props["group_id"], group_id);
    assert_eq!(props["kind"], "file");
    assert!(!props["name"].as_str().unwrap_or("").is_empty());
    assert!(props["owner"].is_string(), "live metadata should expose owner nickname");
    assert!(props["file_acl"].is_object() && props["user_acl"].is_object());
    assert!(props["attributes"]["file_zone.vendor"].is_string(), "live metadata should expose storage zone attributes");
    eprintln!(
        "live CloudSync /v1/wps/properties ok: name={} size={} owner_present={} attributes={} zone_vendor={}",
        props["name"].as_str().unwrap_or(""),
        props["size"],
        props["owner"].is_string(),
        props["attributes"].as_object().map(|m| m.len()).unwrap_or(0),
        props["attributes"]["file_zone.vendor"].as_str().unwrap_or("")
    );
}
