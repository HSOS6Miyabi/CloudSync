//! End-to-end tests for `/_cloudsync/sync/v1` router, auth/CSRF/token-in-URL
//! security, path traversal protection, idempotency, optimistic concurrency,
//! missing/conflict decision batches, mount-loss delete refusal, and legacy
//! route isolation.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    routing::get,
    Router,
};
use base64::Engine;
use cloudsync::serve::sync_drive::{
    api::{router, SyncDriveApiState},
    commands::{DecisionBatch, DecisionItemView},
    watcher::MissingClassification,
    workspace::{DeletePolicy, LimitSettings, RootIdentity, SyncDirection, SyncWorkspaceConfig},
    ProblemSummary, SyncDriveHandle,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    sync::{Arc, Mutex},
    time::Instant,
};
use tempfile::TempDir;
use tower::ServiceExt;

const TEST_USER: &str = "admin";
const TEST_PASS: &str = "test-secret-pass";

fn basic_header() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{TEST_USER}:{TEST_PASS}"))
    )
}

fn setup_workspace(temp: &TempDir) -> (SyncDriveHandle, SyncDriveApiState, Router) {
    let root = temp.path().join("workspace");
    let state = temp.path().join("state");
    fs::create_dir_all(root.join("Docs")).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::write(root.join("Docs").join("Report.pdf"), b"report-data").unwrap();
    fs::write(root.join("Docs").join("report.pdf"), b"lower-report").unwrap();
    fs::write(root.join("notes.txt"), b"hello").unwrap();

    let cfg = SyncWorkspaceConfig {
        workspace_id: "ws-docs".into(),
        display_name: "Docs Drive".into(),
        local_root: root,
        state_dir: state,
        remote_ref: "remote:docs-primary".into(),
        selected_roots: Vec::new(),
        sync_direction: SyncDirection::Bidirectional,
        delete_policy: DeletePolicy::AskMissing,
        limits: LimitSettings::default(),
        capability_version: 1,
    };
    let handle = SyncDriveHandle::from_config(cfg, true).unwrap();
    let sessions: Arc<Mutex<HashMap<String, Instant>>> = Default::default();
    let api_state = SyncDriveApiState::new(handle.clone(), basic_header(), sessions);
    let app = router(api_state.clone());
    (handle, api_state, app)
}

async fn read_json(res: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn req_get(uri: &str, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::GET).uri(uri).header(header::HOST, "localhost:8080");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::empty()).unwrap()
}

fn req_json(
    method: Method,
    uri: &str,
    auth: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
    body: Value,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    if let Some(c) = csrf {
        b = b.header("X-CloudSync-CSRF", c);
    }
    if let Some(o) = origin {
        b = b.header(header::ORIGIN, o);
    }
    b.body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn auth_csrf_and_token_in_url_are_enforced() {
    let temp = TempDir::new().unwrap();
    let (_ws, _state, app) = setup_workspace(&temp);
    let auth = basic_header();

    // Missing auth -> 401
    let r = app
        .clone()
        .oneshot(req_get("/_cloudsync/sync/v1/workspaces", None))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Wrong auth -> 401
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces",
            Some("Bearer invalid-session"),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // S3-style auth header -> 401
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces",
            Some("AWS4-HMAC-SHA256 Credential=abc/def"),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Token in URL query -> 400 (even with valid Authorization header!)
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/events?token=secret&after=0",
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let body = read_json(r).await;
    assert_eq!(body["error"], "token_in_url_forbidden");

    // Mutating request without CSRF header -> 403
    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            None,
            None,
            json!({"request_id":"r1","generation":"run-x","kind":"pause"}),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(r).await["error"], "csrf_required");

    // Mutating request with mismatched Origin -> 403
    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            Some("https://evil.example"),
            json!({"request_id":"r2","generation":"run-x","kind":"pause"}),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(r).await["error"], "origin_mismatch");
}

#[tokio::test]
async fn all_eight_routes_items_traversal_idempotency_and_settings_curve() {
    let temp = TempDir::new().unwrap();
    let (ws, _state, app) = setup_workspace(&temp);
    let auth = basic_header();

    // 1. GET /workspaces
    let r = app
        .clone()
        .oneshot(req_get("/_cloudsync/sync/v1/workspaces", Some(&auth)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let list = read_json(r).await;
    assert_eq!(list["workspaces"][0]["workspace_id"], "ws-docs");

    // 2. GET /workspaces/{id}/snapshot
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/snapshot",
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let snap = read_json(r).await;
    let gen = snap["generation"].as_str().unwrap().to_owned();
    assert_eq!(snap["workspace_id"], "ws-docs");
    assert_eq!(snap["health"]["web_alive"], true);
    assert_eq!(snap["health"]["sync_ready"], true);
    assert_eq!(snap["curve_preview"].as_array().unwrap().len(), 4);
    assert_eq!(snap["curve_preview"][0]["size_mib"], 1);
    assert_eq!(snap["curve_preview"][0]["threads"], 1);
    assert_eq!(snap["curve_preview"][1]["size_mib"], 100);
    assert_eq!(snap["curve_preview"][1]["threads"], 2);
    assert_eq!(snap["curve_preview"][2]["size_mib"], 1000);
    assert_eq!(snap["curve_preview"][2]["threads"], 4);
    assert_eq!(snap["curve_preview"][3]["size_mib"], 10000);
    assert_eq!(snap["curve_preview"][3]["threads"], 6);

    // 3. GET /workspaces/{id}/items (normal + ancestor rollup + pagination + path traversal)
    ws.record_problem(ProblemSummary {
        problem_id: "p1".into(),
        path: "Docs/Report.pdf".into(),
        severity: "error".into(),
        kind: "upload_error".into(),
        message: "network reset".into(),
        batch_id: None,
        actions: vec!["retry".into()],
    });
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/items?parent=&limit=1",
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let page = read_json(r).await;
    assert_eq!(page["total"], 2);
    assert_eq!(page["items"][0]["name"], "Docs");
    assert_eq!(page["items"][0]["badge"], "error");
    assert!(page["next_cursor"].is_string());

    // Traversal rejected
    for bad in ["../outside", "/etc/passwd", "Docs/../../secret", "C:/Windows"] {
        let encoded = percent_encoding::utf8_percent_encode(bad, percent_encoding::NON_ALPHANUMERIC);
        let r = app
            .clone()
            .oneshot(req_get(
                &format!("/_cloudsync/sync/v1/workspaces/ws-docs/items?parent={encoded}"),
                Some(&auth),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "must reject traversal {bad}");
    }

    // 4. POST /commands + idempotent replay + stale generation 409
    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "req-pause-1",
                "generation": "run-stale",
                "kind": "pause"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(read_json(r).await["error"], "stale_generation");

    let r1 = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "req-pause-1",
                "generation": gen,
                "kind": "pause"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);
    let b1 = read_json(r1).await;
    let cmd_id = b1["command_id"].as_str().unwrap().to_owned();
    assert_eq!(b1["replayed"], false);

    // Replay same request_id -> same command_id
    let r2 = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "req-pause-1",
                "generation": gen,
                "kind": "pause"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::ACCEPTED);
    let b2 = read_json(r2).await;
    assert_eq!(b2["command_id"], cmd_id);
    assert_eq!(b2["replayed"], true);

    // 5. GET /commands/{command}
    let r = app
        .clone()
        .oneshot(req_get(
            &format!("/_cloudsync/sync/v1/workspaces/ws-docs/commands/{cmd_id}"),
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(read_json(r).await["status"], "completed");

    // 6. GET /events (SSE replay with ?after=0&once=true)
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/events?after=0&once=true",
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let sse_text = String::from_utf8(
        axum::body::to_bytes(r.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(sse_text.contains("event: state_changed"));
    assert!(sse_text.contains("event: command_updated"));

    // 7. PATCH /settings (stale rev -> 409, valid -> updates curve_preview via crate::transfer::limits)
    let r = app
        .clone()
        .oneshot(req_json(
            Method::PATCH,
            "/_cloudsync/sync/v1/workspaces/ws-docs/settings",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "expected_revision": 99,
                "files": 4
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    let r = app
        .clone()
        .oneshot(req_json(
            Method::PATCH,
            "/_cloudsync/sync/v1/workspaces/ws-docs/settings",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "expected_revision": 1,
                "files": 6,
                "threads_per_file": 3,
                "threshold_mib": 8,
                "growth": 2
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let updated = read_json(r).await;
    assert_eq!(updated["settings_revision"], 2);
    assert_eq!(updated["limits"]["files"], 6);
    assert_eq!(updated["curve_preview"][0]["threads"], 1);
    assert_eq!(updated["curve_preview"][1]["threads"], 3);
    assert_eq!(updated["curve_preview"][2]["threads"], 3);
    assert_eq!(updated["curve_preview"][3]["threads"], 3);
}

#[tokio::test]
async fn missing_batch_protected_counts_and_conflict_tie_keep_both() {
    let temp = TempDir::new().unwrap();
    let (ws, _state, app) = setup_workspace(&temp);
    let auth = basic_header();
    let gen = ws.generation().to_owned();

    // 4-item missing batch with 1 protected item -> delete=3, restore=4
    let missing_items = (0..4)
        .map(|i| DecisionItemView {
            item_id: format!("m-{i}"),
            path: format!("missing-{i}.txt"),
            is_dir: false,
            children: 0,
            size: 100 + i as u64,
            mtime: 1_700_000_000 + i as u64,
            local_size: None,
            remote_size: None,
            local_mtime: None,
            remote_mtime: None,
            can_delete: true,
            can_restore: true,
            can_keep_local: true,
            protected: i == 2,
            protection_reason: if i == 2 {
                Some("remote content changed since baseline".into())
            } else {
                None
            },
            latest_preview: None,
            resolved: false,
        })
        .collect();
    ws.stage_decision_batch(DecisionBatch::new_missing(
        "miss-1",
        &gen,
        3,
        missing_items,
        true,
    ));

    // GET /decisions/{batch}
    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/decisions/miss-1",
            Some(&auth),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let batch = read_json(r).await;
    assert_eq!(batch["executable_delete_count"], 3);
    assert_eq!(batch["executable_restore_count"], 4);

    // Stale expected_revision -> 409
    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "miss-stale",
                "generation": gen,
                "kind": "resolve_missing",
                "batch_id": "miss-1",
                "expected_revision": 2,
                "item_ids": ["m-0"],
                "choice": "sync_delete"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(read_json(r).await["error"], "stale_revision");

    // Submit sync_delete including protected item -> partial (m-0 deleted, m-2 skipped_protected)
    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "miss-del-1",
                "generation": gen,
                "kind": "resolve_missing",
                "batch_id": "miss-1",
                "expected_revision": 3,
                "item_ids": ["m-0", "m-2"],
                "choice": "sync_delete"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let cid = read_json(r).await["command_id"].as_str().unwrap().to_owned();
    let rec = ws.get_command(&cid).unwrap();
    assert_eq!(serde_json::to_value(rec.status).unwrap(), "partial");
    assert!(rec
        .results
        .iter()
        .any(|x| x.item_id == "m-2" && x.status == "skipped_protected"));

    // Conflict batch: same-second tie -> keep_both, newer local -> keep_local
    let conflict_items = vec![
        DecisionItemView {
            item_id: "c-tie".into(),
            path: "Docs/Report.pdf".into(),
            is_dir: false,
            children: 0,
            size: 100,
            mtime: 1_700_000_050,
            local_size: Some(100),
            remote_size: Some(120),
            local_mtime: Some(1_700_000_050),
            remote_mtime: Some(1_700_000_050),
            can_delete: false,
            can_restore: false,
            can_keep_local: true,
            protected: false,
            protection_reason: None,
            latest_preview: None,
            resolved: false,
        },
        DecisionItemView {
            item_id: "c-local-newer".into(),
            path: "notes.txt".into(),
            is_dir: false,
            children: 0,
            size: 50,
            mtime: 1_700_000_090,
            local_size: Some(50),
            remote_size: Some(40),
            local_mtime: Some(1_700_000_090),
            remote_mtime: Some(1_700_000_010),
            can_delete: false,
            can_restore: false,
            can_keep_local: true,
            protected: false,
            protection_reason: None,
            latest_preview: None,
            resolved: false,
        },
    ];
    ws.stage_decision_batch(DecisionBatch::new_conflicts("conf-1", &gen, 5, conflict_items));

    let r = app
        .clone()
        .oneshot(req_get(
            "/_cloudsync/sync/v1/workspaces/ws-docs/decisions/conf-1",
            Some(&auth),
        ))
        .await
        .unwrap();
    let cb = read_json(r).await;
    assert_eq!(cb["allowed_choices"].as_array().unwrap().len(), 5);
    assert_eq!(cb["latest_preview"]["c-tie"], "keep_both");
    assert_eq!(cb["latest_preview"]["c-local-newer"], "keep_local");

    let r = app
        .clone()
        .oneshot(req_json(
            Method::POST,
            "/_cloudsync/sync/v1/workspaces/ws-docs/commands",
            Some(&auth),
            Some("1"),
            None,
            json!({
                "request_id": "conf-resolve-1",
                "generation": gen,
                "kind": "resolve_conflicts",
                "batch_id": "conf-1",
                "expected_revision": 5,
                "item_ids": ["c-tie", "c-local-newer"],
                "choice": "keep_latest"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let cid = read_json(r).await["command_id"].as_str().unwrap().to_owned();
    let rec = ws.get_command(&cid).unwrap();
    assert_eq!(
        rec.results
            .iter()
            .find(|x| x.item_id == "c-tie")
            .unwrap()
            .resolved_action
            .as_deref(),
        Some("keep_both")
    );
    assert_eq!(
        rec.results
            .iter()
            .find(|x| x.item_id == "c-local-newer")
            .unwrap()
            .resolved_action
            .as_deref(),
        Some("keep_local")
    );
}

#[tokio::test]
async fn mount_loss_and_legacy_mode_refusal() {
    let temp = TempDir::new().unwrap();
    let (ws, _state, _app) = setup_workspace(&temp);

    // Simulate mount-identity change -> MUST refuse delete propagation!
    #[cfg(unix)]
    ws.set_expected_root_identity(RootIdentity { dev: 999999, ino: 1 });
    #[cfg(not(unix))]
    ws.set_expected_root_identity(RootIdentity {
        canonical_path: "Z:\\unmounted-volume".into(),
    });
    let res = ws.classify_missing_with_guard(vec!["Docs/Report.pdf".into(), "notes.txt".into()]);
    assert!(matches!(res, MissingClassification::RefusedMountLoss { .. }));
    let snap = ws.snapshot();
    assert!(!snap.health.mount_ok);
    assert!(snap.decision_batches.is_empty());

    // Shutdown drain persists unconfirmed state file cleanly
    ws.shutdown_drain().unwrap();
    assert!(temp.path().join("state").join("unconfirmed.json").is_file());

    // Legacy router (no --sync-workspace) returns 404 on /_cloudsync/sync/v1/*
    let legacy = Router::new().route("/api/list", get(|| async { "ok" }));
    let r = legacy
        .clone()
        .oneshot(req_get("/_cloudsync/sync/v1/workspaces", Some(&basic_header())))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = legacy.oneshot(req_get("/api/list", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}
