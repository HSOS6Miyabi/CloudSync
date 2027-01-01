//! End-to-end tests for `/v1/thumbnail` cloud/local policy and
//! `/v1/wps/properties`: mock local DocumentIndexer + mock WPS native cloud
//! service + real CloudSync HTTP router and WPS sync baseline.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc,Mutex};
use std::path::PathBuf;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use cloudsync::server::Server;
use serde_json::{json, Value};
use tower::ServiceExt;

const TOKEN: &str = "cloudsync-wps-media-integration-token";
const GROUP: i64 = 2_522_670_793;

fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let pixels = image::RgbImage::from_fn(width as u32, height as u32, |x, y| {
        image::Rgb([(x % 256) as u8, (y % 256) as u8, 120])
    });
    let mut bytes = Vec::new();
    image::ImageEncoder::write_image(
        image::codecs::jpeg::JpegEncoder::new(&mut bytes),
        pixels.as_raw(),
        width as u32,
        height as u32,
        image::ExtendedColorType::Rgb8,
    )
    .unwrap();
    bytes
}

fn png(width: u32, height: u32) -> Vec<u8> {
    // Local thumbnails must survive a full decode and normalization.
    let pixels = image::RgbImage::from_fn(width, height, |x, y| image::Rgb([x as u8, y as u8, 80]));
    let mut bytes = Vec::new();
    image::ImageEncoder::write_image(
        image::codecs::png::PngEncoder::new(&mut bytes),
        pixels.as_raw(),
        width,
        height,
        image::ExtendedColorType::Rgb8,
    ).unwrap();
    bytes
}

// Only test-owned paths may be queued here. The signed mock responds
// after the selected mutation, deterministically within the network await.
enum MediaRace{Baseline(PathBuf),ReplacePhysical(PathBuf),TransformMarker(PathBuf)}
#[derive(Clone, Default)]
struct WpsCounters {
    thumbnail: Arc<AtomicUsize>,
    signed: Arc<AtomicUsize>,
    metadata: Arc<AtomicUsize>,
    race:Arc<Mutex<Option<MediaRace>>>,
}

#[derive(Clone, Copy)]
enum LocalMode {
    Png,
    Missing,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cloud_first_falls_back_to_local_and_local_first_only_falls_back_when_local_fails() {
    // ---- mock WPS cloud service: file 502 has a cloud thumbnail, 501 is unsupported.
    let wps_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wps_base = format!("http://{}", wps_listener.local_addr().unwrap());
    let wps_thumb = jpeg(64, 48);
    let wps_png = png(32, 24);
    let counters = WpsCounters::default();
    let wps_app = Router::new()
        .route("/api/v5/files/pic/thumbnail", get({
            let wps_base = wps_base.clone();
            move |State(c): State<WpsCounters>, Query(q): Query<HashMap<String, String>>| {
                let wps_base = wps_base.clone();
                async move {
                    c.thumbnail.fetch_add(1, Ordering::SeqCst);
                    assert!(q.contains_key("fileids"), "v5 endpoint must receive fileids: {q:?}");
                    assert!(q.contains_key("max_edge"), "v5 endpoint must receive max_edge: {q:?}");
                    let id = q.get("fileids").cloned().unwrap_or_default();
                    if id == "501" {
                        Json(json!({"result":"ok","failed":{"501":{"result":"thumbnailNotSupported","msg":"此文件不支持缩略图"}},"files_thumbnail_url":{}})).into_response()
                    } else {
                        Json(json!({"result":"ok","failed":{},"files_thumbnail_url":{id: format!("{wps_base}/signed/thumb.jpg?max_edge=64")}})).into_response()
                    }
                }
            }
        }))
        .route("/signed/thumb.jpg", get({
            let wps_thumb = wps_thumb.clone();
            move |State(c): State<WpsCounters>| {
                let bytes = wps_thumb.clone();
                async move {
                    c.signed.fetch_add(1, Ordering::SeqCst);
                    match c.race.lock().unwrap().take(){
                        Some(MediaRace::Baseline(db))=>{
                            let conn=rusqlite::Connection::open(db).unwrap();
                            let raw:String=conn.query_row("SELECT data FROM wps_base WHERE path='photo.jpg'",[],|r|r.get(0)).unwrap();
                            let mut row:Value=serde_json::from_str(&raw).unwrap();
                            row["fver"]=json!(row["fver"].as_i64().unwrap()+1);
                            conn.execute("UPDATE wps_base SET data=?1 WHERE path='photo.jpg'",[row.to_string()]).unwrap();
                        }
                        Some(MediaRace::TransformMarker(db))=>{
                            let conn=rusqlite::Connection::open(db).unwrap();
                            conn.execute("UPDATE wps_meta SET value=?1 WHERE key='transform_fingerprint'",["a".repeat(64)]).unwrap();
                        }
                        Some(MediaRace::ReplacePhysical(path))=>{
                            use std::io::Write;
                            let old=path.with_extension("held-old");
                            assert!(!old.exists());std::fs::rename(&path,&old).unwrap();
                            let mut new=std::fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
                            new.write_all(b"local photo bytes").unwrap();
                        }
                        None=>{}
                    }
                    ([(header::CONTENT_TYPE, "image/jpeg")], bytes)
                }
            }
        }))
        .route("/api/v5/files/{file_id}/metadata", get({
            move |State(c): State<WpsCounters>, Path(file_id): Path<i64>| async move {
                c.metadata.fetch_add(1, Ordering::SeqCst);
                let (fname, fsize, fsha) = if file_id == 501 {
                    ("cloud-only.jpg", 18, "2222222222222222222222222222222222222222")
                } else {
                    ("photo.jpg", 17, "1111111111111111111111111111111111111111")
                };
                Json(json!({
                    "result":"ok",
                    "fileinfo":{"fileid":file_id,"groupid":GROUP,"parentid":0,"fname":fname,"fsize":fsize,"physical_size":fsize,"fsha":fsha,"ftype":"file","fver":1,"ctime":1776329719i64,"mtime":1776329719i64,"user_nickname":"Test Owner","link_id":"linkid","link_url":"https://www.kdocs.cn/l/linkid"},
                    "groupinfo":{"groupid":GROUP,"name":"Test Space","type":"corpspecial","ctime":1745816112i64,"mtime":1745816112i64,"corpid":619603640i64},
                    "file_zone":{"bucket":"wps-file","region":"beijing","vendor":"obscn"},
                    "file_acl":{"modify":"1"},
                    "user_acl":{"read":1,"download":1,"print":1,"secret":0}
                }))
            }
        }))
        .with_state(counters.clone());
    let wps_task = tokio::spawn(async move { axum::serve(cloudsync::listener::low_latency(wps_listener), wps_app).await.unwrap() });

    // ---- mock local DocumentIndexer. It can succeed (PNG) or be unavailable.
    async fn start_local(mode: LocalMode) -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/api/cloud-export/thumbnail", get({
                let calls = calls.clone();
                move || {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        match mode {
                            LocalMode::Png => ([(header::CONTENT_TYPE, "image/png")], png(32, 24)).into_response(),
                            LocalMode::Missing => (StatusCode::NOT_FOUND, "no local thumbnail").into_response(),
                        }
                    }
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(cloudsync::listener::low_latency(listener), app).await.unwrap() });
        (base, calls)
    }

    async fn fixture_with_entries(policy: &str, local: LocalMode, wps_base: &str) -> (Router, tempfile::TempDir, cloudsync::model::Entry, cloudsync::model::Entry, Arc<AtomicUsize>) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("files");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("photo.jpg"), b"local photo bytes").unwrap();
        std::fs::write(root.join("cloud-only.jpg"), b"another local file").unwrap();
        let state = directory.path().join("state");
        let server = Server::open(&root, &state, TOKEN.into()).unwrap();
        let (photo, cloud_only) = {
            let db = server.db.lock().unwrap();
            (db.entry("photo.jpg").unwrap(), db.entry("cloud-only.jpg").unwrap())
        };
        std::fs::create_dir_all(&state).unwrap();
        let conn = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
        conn.execute("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID", []).unwrap();
        // Real sync initialization persists this exact marker even with no transforms.
        conn.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO wps_meta VALUES('transform_fingerprint','off');").unwrap();
        for (path, remote_id, fsha, entry) in [
            ("photo.jpg", 502i64, "1111111111111111111111111111111111111111", &photo),
            ("cloud-only.jpg", 501i64, "2222222222222222222222222222222222222222", &cloud_only),
        ] {
            let row = json!({"kind":"file","hash":entry.hash,"size":entry.size,"group_id":GROUP,"remote_id":remote_id,"fver":1,"remote_mtime":1776329719i64,"remote_size":entry.size,"fsha":fsha});
            conn.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)", rusqlite::params![path, row.to_string()]).unwrap();
        }
        drop(conn);
        let storage = directory.path().join("wps.json");
        let config = json!({
            "backend":"wps",
            "processor_family":"cloudsync",
            "options":{
                "cookie":"wps_sid=test-cookie",
                "drive_base":wps_base,
                "account_base":wps_base,
                "thumbnail_policy":policy,
                "cloud_thumbnail_hosts":"127.0.0.1",
                "cloud_thumbnail_allow_http":"true"
            },
            "credentials":{}
        });
        std::fs::write(&storage, config.to_string()).unwrap();
        let (local_base, local_calls) = start_local(local).await;
        // reqwest::blocking::Client construction must happen outside the async
        // context (the production server calls this before `block_on`).
        let server = tokio::task::spawn_blocking(move || {
            server.with_document_indexer(&local_base, "b".repeat(24)).unwrap().with_wps_cloud_media(&storage).unwrap()
        })
        .await
        .unwrap();
        (server.router(), directory, photo, cloud_only, local_calls)
    }

    // Fresh counters per WPS mock cannot be reset; use deltas for assertions.
    async fn fetch(app: &Router, uri: &str) -> (StatusCode, Option<String>, Vec<u8>) {
        let response = app.clone().oneshot(Request::builder().uri(uri).header("authorization", format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();
        let status = response.status();
        let source = response.headers().get("x-cloudsync-thumbnail-source").and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap().to_vec();
        (status, source, body)
    }
    // ---- cloud_first: cloud success.
    let before = counters.thumbnail.load(Ordering::SeqCst);
    let (app, _dir, photo, _cloud_only, local_calls) = fixture_with_entries("cloud_first", LocalMode::Missing, &wps_base).await;
    let (status, source, body) = fetch(&app, &format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64", photo.modified, photo.size, photo.hash)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(source.as_deref(), Some("cloud"));
    assert_eq!(body, wps_thumb);
    assert_eq!(local_calls.load(Ordering::SeqCst), 0, "cloud success must not touch local indexer");
    assert!(counters.thumbnail.load(Ordering::SeqCst) > before);
    assert!(counters.signed.load(Ordering::SeqCst) > 0);

    // The exact same provider file ID/local content can acquire a different
    // WPS revision in the live baseline while the signed media response is
    // pending. Also exercise a same-content local file object replacement.
    // The outdated request must not release cloud OR local fallback bytes.
    for race_kind in 0..3{
        let (app,dir,photo,_,local_calls)=fixture_with_entries("cloud_first",LocalMode::Png,&wps_base).await;
        let race=match race_kind{
            0=>MediaRace::Baseline(dir.path().join("state/wps-sync.db")),
            1=>MediaRace::ReplacePhysical(dir.path().join("files/photo.jpg")),
            _=>MediaRace::TransformMarker(dir.path().join("state/wps-sync.db")),
        };
        let calls_before=(counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst));
        assert!(counters.race.lock().unwrap().replace(race).is_none());
        let (status,source,_)=fetch(&app,&format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64",photo.modified,photo.size,photo.hash)).await;
        assert_eq!(status,StatusCode::CONFLICT);
        assert_eq!(source,None);
        assert_eq!(local_calls.load(Ordering::SeqCst),0);
        assert!(counters.race.lock().unwrap().is_none(),"race hook must actually run");
        assert_eq!((counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst)),(calls_before.0+1,calls_before.1+1,calls_before.2+2));
    }

    // An independently configured media companion must not consult the vendor
    // unless the selected baseline proves the exact ordinary transform marker.
    // Preserve the resident local source and provider metadata behavior.
    for marker in [Some("active-transform"),Some("OFF"),None]{
        let (app,dir,photo,_,local_calls)=fixture_with_entries("cloud_first",LocalMode::Png,&wps_base).await;
        let conn=rusqlite::Connection::open(dir.path().join("state/wps-sync.db")).unwrap();
        if let Some(value)=marker{
            assert_eq!(conn.execute("UPDATE wps_meta SET value=?1 WHERE key='transform_fingerprint'",[value]).unwrap(),1);
        }else{
            assert_eq!(conn.execute("DELETE FROM wps_meta WHERE key='transform_fingerprint'",[]).unwrap(),1);
        }
        drop(conn);
        let before=(counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst));
        let (status,source,body)=fetch(&app,&format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64",photo.modified,photo.size,photo.hash)).await;
        assert_eq!(status,StatusCode::OK);assert_eq!(source.as_deref(),Some("local"));assert_eq!(body,wps_png);assert_eq!(local_calls.load(Ordering::SeqCst),1);
        assert_eq!((counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst)),before,"unqualified transform marker must make zero vendor requests");
        let (status,_,_)=fetch(&app,&format!("/v1/wps/properties?path=photo.jpg&modified={}&size={}&hash={}",photo.modified,photo.size,photo.hash)).await;
        assert_eq!(status,StatusCode::OK,"properties are not a vendor thumbnail");
        assert_eq!((counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst)),(before.0,before.1,before.2+1));
    }
    // If the local indexer is unavailable, a missing metadata table is still
    // never permission to query the vendor or report a misleading cloud image.
    {
        let (app,dir,photo,_,local_calls)=fixture_with_entries("cloud_first",LocalMode::Missing,&wps_base).await;
        let conn=rusqlite::Connection::open(dir.path().join("state/wps-sync.db")).unwrap();conn.execute("DROP TABLE wps_meta",[]).unwrap();drop(conn);
        let before=(counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst));
        let (status,source,_)=fetch(&app,&format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64",photo.modified,photo.size,photo.hash)).await;
        assert_eq!(status,StatusCode::NOT_FOUND);assert_eq!(source,None);assert_eq!(local_calls.load(Ordering::SeqCst),1);
        assert_eq!((counters.thumbnail.load(Ordering::SeqCst),counters.signed.load(Ordering::SeqCst),counters.metadata.load(Ordering::SeqCst)),before);
    }

    // ---- cloud_first: cloud failure -> automatic local fallback.
    let before = counters.thumbnail.load(Ordering::SeqCst);
    let (app, _dir, _photo, cloud_only, _local_calls) = fixture_with_entries("cloud_first", LocalMode::Png, &wps_base).await;
    let (status, source, body) = fetch(&app, &format!("/v1/thumbnail?path=cloud-only.jpg&modified={}&size={}&hash={}&max_edge=64", cloud_only.modified, cloud_only.size, cloud_only.hash)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(source.as_deref(), Some("local"), "cloud failure must fall back to local");
    assert_eq!(body, wps_png);
    assert!(counters.thumbnail.load(Ordering::SeqCst) > before);

    // ---- local_first: local success never calls WPS.
    let before = counters.thumbnail.load(Ordering::SeqCst);
    let (app, _dir, photo, _cloud_only, local_calls) = fixture_with_entries("local_first", LocalMode::Png, &wps_base).await;
    let (status, source, body) = fetch(&app, &format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64", photo.modified, photo.size, photo.hash)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(source.as_deref(), Some("local"));
    assert_eq!(body, wps_png);
    assert!(local_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(counters.thumbnail.load(Ordering::SeqCst), before, "local_first must not call WPS when local succeeds");

    // ---- local_first: ordinary untransformed local preview unavailable -> cloud.
    let before = counters.thumbnail.load(Ordering::SeqCst);
    let (app, _dir, photo, _cloud_only, _local_calls) = fixture_with_entries("local_first", LocalMode::Missing, &wps_base).await;
    let (status, source, body) = fetch(&app, &format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64", photo.modified, photo.size, photo.hash)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(source.as_deref(), Some("cloud"), "local failure must fall through to cloud in local_first");
    assert_eq!(body, wps_thumb);
    assert!(counters.thumbnail.load(Ordering::SeqCst) > before);

    // ---- local policy: WPS is never called even when local fails.
    let before = counters.thumbnail.load(Ordering::SeqCst);
    let (app, _dir, photo, _cloud_only, _local_calls) = fixture_with_entries("local", LocalMode::Missing, &wps_base).await;
    let (status, source, _body) = fetch(&app, &format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64", photo.modified, photo.size, photo.hash)).await;
    assert!(!status.is_success());
    assert_eq!(source, None);
    assert_eq!(counters.thumbnail.load(Ordering::SeqCst), before, "local policy must make no WPS call");

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW,SetFileAttributesW,FILE_ATTRIBUTE_OFFLINE};
        let (app,dir,photo,cloud_only,local_calls)=fixture_with_entries("local_first",LocalMode::Png,&wps_base).await;
        for name in ["photo.jpg","cloud-only.jpg"]{
            let path=dir.path().join("files").join(name);
            let wide:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
            let attrs=unsafe{GetFileAttributesW(wide.as_ptr())};
            assert_ne!(attrs,u32::MAX);
            assert_ne!(unsafe{SetFileAttributesW(wide.as_ptr(),attrs|FILE_ATTRIBUTE_OFFLINE)},0);
        }
        let (status,source,body)=fetch(&app,&format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=64",photo.modified,photo.size,photo.hash)).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(source.as_deref(),Some("cloud"));
        assert_eq!(body,wps_thumb);
        let (status,_,_)=fetch(&app,&format!("/v1/thumbnail?path=cloud-only.jpg&modified={}&size={}&hash={}&max_edge=64",cloud_only.modified,cloud_only.size,cloud_only.hash)).await;
        assert_eq!(status,StatusCode::NOT_FOUND);
        assert_eq!(local_calls.load(Ordering::SeqCst),0,"offline thumbnails must never call the local content reader, including cloud failure");
    }

    // ---- invalid max_edge is rejected before any source is tried.
    let (app, _dir, photo, _cloud_only, _local_calls) = fixture_with_entries("cloud_first", LocalMode::Png, &wps_base).await;
    let (status, _, _) = fetch(&app, &format!("/v1/thumbnail?path=photo.jpg&modified={}&size={}&hash={}&max_edge=8", photo.modified, photo.size, photo.hash)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // ---- cloud properties endpoint: typed properties + flattened attributes.
    let (app, _dir, photo, _cloud_only, _local_calls) = fixture_with_entries("cloud_first", LocalMode::Png, &wps_base).await;
    let response = app.clone().oneshot(Request::builder().uri(format!("/v1/wps/properties?path=photo.jpg&modified={}&size={}&hash={}", photo.modified, photo.size, photo.hash)).header("authorization", format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let props: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(props["file_id"], 502);
    assert_eq!(props["group_id"], GROUP);
    assert_eq!(props["name"], "photo.jpg");
    assert_eq!(props["owner"], "Test Owner");
    assert_eq!(props["storage"]["vendor"], "obscn");
    assert_eq!(props["file_acl"]["modify"], true);
    assert_eq!(props["user_acl"]["download"], true);
    assert_eq!(props["attributes"]["file_zone.bucket"], "wps-file");
    assert_eq!(props["attributes"]["fileinfo.link_id"], "linkid");
    assert!(props.get("content").is_none());

    wps_task.abort();
}
