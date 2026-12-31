//! Axum router for `/_cloudsync/sync/v1` management & SSE endpoints.
//!
//! Security model:
//! - Mounted ONLY when `--sync-workspace <path>` is explicitly configured.
//! - Rejects ANY auth token placed in URL query parameters (`400 Bad Request`).
//! - Requires valid admin Basic or active Bearer session header (`401 Unauthorized`).
//!   Anonymous requests, share tokens, and S3 signatures are never admitted.
//! - State-mutating requests (`POST`, `PATCH`, `PUT`, `DELETE`) require a
//!   non-empty `X-CloudSync-CSRF` header and matching `Origin` host (if `Origin`
//!   is sent), returning `403 Forbidden` otherwise.
//! - Designed to be routed BEFORE the HTTP transfer concurrency semaphore so
//!   slow uploads/downloads and SSE streams never starve control endpoints.

use super::{CommandError, SettingsPatchRequest, SyncDriveHandle};
use crate::serve::sync_drive::commands::CommandRequest;
use crate::serve::sync_drive::events::ReplayResult;
use axum::{
    body::Body,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, patch, post},
    Json, Router,
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub const API_PREFIX: &str = "/_cloudsync/sync/v1";
pub const CSRF_HEADER: &str = "x-cloudsync-csrf";
const SESSION_TTL_SECS: u64 = 43_200;

const FORBIDDEN_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "auth",
    "authorization",
    "bearer",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "x-amz-signature",
    "awsaccesskeyid",
];

#[derive(Clone)]
pub struct SyncDriveApiState {
    pub workspace: SyncDriveHandle,
    pub basic_auth: String,
    pub sessions: Arc<Mutex<HashMap<String, Instant>>>,
}

impl SyncDriveApiState {
    pub fn new(
        workspace: SyncDriveHandle,
        basic_auth: String,
        sessions: Arc<Mutex<HashMap<String, Instant>>>,
    ) -> Self {
        Self {
            workspace,
            basic_auth,
            sessions,
        }
    }

    fn is_authorized(&self, headers: &HeaderMap) -> bool {
        let mut iter = headers.get_all(header::AUTHORIZATION).iter();
        let Some(first) = iter.next() else {
            return false;
        };
        if iter.next().is_some() {
            return false;
        }
        let Ok(auth) = first.to_str() else {
            return false;
        };
        if auth.starts_with("AWS") {
            return false;
        }
        if bool::from(auth.as_bytes().ct_eq(self.basic_auth.as_bytes())) {
            return true;
        }
        if auth.starts_with("Bearer ") {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            return sessions
                .get(auth)
                .is_some_and(|t| t.elapsed().as_secs() < SESSION_TTL_SECS);
        }
        false
    }
}

/// Build the `/_cloudsync/sync/v1` router (relative routes mounted at `API_PREFIX`
/// or standalone via `router()`).
pub fn router(state: SyncDriveApiState) -> Router {
    let inner = Router::new()
        .route("/workspaces", get(list_workspaces))
        .route("/workspaces/{id}/snapshot", get(get_snapshot))
        .route("/workspaces/{id}/items", get(get_items))
        .route("/workspaces/{id}/events", get(get_events))
        .route("/workspaces/{id}/decisions/{batch}", get(get_decision))
        .route("/workspaces/{id}/commands", post(post_command))
        .route("/workspaces/{id}/commands/{command}", get(get_command))
        .route("/workspaces/{id}/settings", patch(patch_settings))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth_and_csrf_guard))
        .with_state(state);

    Router::new().nest(API_PREFIX, inner)
}

fn has_token_in_query(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let raw_key = pair.split('=').next().unwrap_or("").trim();
        let decoded = percent_encoding::percent_decode_str(raw_key)
            .decode_utf8()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| raw_key.to_owned());
        let key = decoded.trim().to_ascii_lowercase();
        FORBIDDEN_QUERY_KEYS.contains(&key.as_str())
    })
}

fn origin_matches_host(headers: &HeaderMap) -> bool {
    let Some(origin_val) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return false;
    };
    let Ok(origin_uri) = origin_str.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(origin_auth) = origin_uri.authority() else {
        return false;
    };
    let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    origin_auth.as_str().eq_ignore_ascii_case(host_val.trim())
}

fn apply_api_headers(res: &mut Response, is_sse: bool) {
    res.headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    res.headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| "no-store".parse().unwrap());
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; sandbox".parse().unwrap(),
    );
    if is_sse {
        res.headers_mut()
            .insert("x-accel-buffering", "no".parse().unwrap());
    }
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let mut res = (
        status,
        Json(json!({
            "error": code,
            "message": message.into(),
        })),
    )
        .into_response();
    apply_api_headers(&mut res, false);
    res
}

async fn auth_and_csrf_guard(
    State(state): State<SyncDriveApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if has_token_in_query(req.uri().query()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "token_in_url_forbidden",
            "credentials must be passed via Authorization header, never in URL query parameters",
        );
    }
    if req.headers().keys().any(|k| k.as_str().starts_with("x-amz-")) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "S3 credentials do not grant sync drive management access",
        );
    }
    if !state.is_authorized(req.headers()) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "valid admin or session Authorization header required",
        );
    }
    let is_mutation = matches!(
        *req.method(),
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    );
    if is_mutation {
        let csrf_ok = {
            let mut vals = req.headers().get_all(CSRF_HEADER).iter();
            match (vals.next(), vals.next()) {
                (Some(v), None) => v.to_str().is_ok_and(|s| !s.trim().is_empty()),
                _ => false,
            }
        };
        if !csrf_ok {
            return json_error(
                StatusCode::FORBIDDEN,
                "csrf_required",
                "mutating sync drive requests require a non-empty X-CloudSync-CSRF header",
            );
        }
        if !origin_matches_host(req.headers()) {
            return json_error(
                StatusCode::FORBIDDEN,
                "origin_mismatch",
                "Origin header does not match Host header",
            );
        }
    }

    let is_sse = req.uri().path().ends_with("/events");
    let mut res = next.run(req).await;
    apply_api_headers(&mut res, is_sse);
    res
}

fn ensure_workspace<'a>(state: &'a SyncDriveApiState, id: &str) -> Result<&'a SyncDriveHandle, Response> {
    if state.workspace.workspace_id() == id {
        Ok(&state.workspace)
    } else {
        Err(json_error(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("unknown workspace '{id}'"),
        ))
    }
}

fn map_cmd_err(err: CommandError) -> Response {
    match err {
        CommandError::NotFound(m) => json_error(StatusCode::NOT_FOUND, "not_found", m),
        CommandError::Conflict { code, message } => {
            json_error(StatusCode::CONFLICT, &code, message)
        }
        CommandError::BadRequest(m) => json_error(StatusCode::BAD_REQUEST, "bad_request", m),
        CommandError::Unavailable(m) => {
            json_error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", m)
        }
    }
}

async fn list_workspaces(State(state): State<SyncDriveApiState>) -> Response {
    Json(json!({
        "workspaces": [state.workspace.summary()],
    }))
    .into_response()
}

async fn get_snapshot(State(state): State<SyncDriveApiState>, Path(id): Path<String>) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    Json(ws.snapshot()).into_response()
}

#[derive(Deserialize)]
struct ItemsQuery {
    #[serde(default)]
    parent: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "default_items_limit")]
    limit: usize,
}

fn default_items_limit() -> usize {
    100
}

async fn get_items(
    State(state): State<SyncDriveApiState>,
    Path(id): Path<String>,
    Query(q): Query<ItemsQuery>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    match ws.list_items(&q.parent, q.cursor.as_deref(), q.limit) {
        Ok(page) => Json(page).into_response(),
        Err(e) => map_cmd_err(e),
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: Option<u64>,
    #[serde(default)]
    once: Option<bool>,
}

async fn get_events(
    State(state): State<SyncDriveApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let after = q.after.or_else(|| {
        headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
    });

    let bus = ws.events().clone();
    let rx = bus.subscribe();
    let initial: Vec<Event> = match after {
        Some(seq) => match bus.replay_after(seq) {
            ReplayResult::Events(evs) => evs
                .into_iter()
                .map(|ev| {
                    Event::default()
                        .id(ev.sequence.to_string())
                        .event(ev.kind.clone())
                        .data(serde_json::to_string(&ev).unwrap_or_default())
                })
                .collect(),
            ReplayResult::Gap {
                oldest_available,
                latest,
            } => vec![Event::default().event("resync_required").data(
                json!({
                    "workspace_id": bus.workspace_id(),
                    "generation": bus.generation(),
                    "reason": "sequence_gap",
                    "oldest_available": oldest_available,
                    "latest": latest,
                })
                .to_string(),
            )],
        },
        None => vec![Event::default().event("ready").data(
            json!({
                "workspace_id": bus.workspace_id(),
                "generation": bus.generation(),
                "event_cursor": bus.current_sequence(),
            })
            .to_string(),
        )],
    };

    if q.once.unwrap_or(false) {
        let s = stream::iter(initial.into_iter().map(Ok::<Event, Infallible>));
        return Sse::new(s)
            .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
            .into_response();
    }

    let live = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let sse = Event::default()
                        .id(ev.sequence.to_string())
                        .event(ev.kind.clone())
                        .data(serde_json::to_string(&ev).unwrap_or_default());
                    return Some((Ok::<Event, Infallible>(sse), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let sse = Event::default().event("resync_required").data(
                        json!({ "reason": "subscriber_lagged" }).to_string(),
                    );
                    return Some((Ok::<Event, Infallible>(sse), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    let combined = stream::iter(initial.into_iter().map(Ok::<Event, Infallible>));
    use futures_util::StreamExt;
    Sse::new(combined.chain(live))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response()
}

async fn get_decision(
    State(state): State<SyncDriveApiState>,
    Path((id, batch_id)): Path<(String, String)>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    match ws.get_decision(&batch_id) {
        Some(batch) => Json(batch).into_response(),
        None => json_error(
            StatusCode::NOT_FOUND,
            "batch_not_found",
            format!("decision batch '{batch_id}' not found"),
        ),
    }
}

async fn post_command(
    State(state): State<SyncDriveApiState>,
    Path(id): Path<String>,
    Json(req): Json<CommandRequest>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    match ws.submit_command(req) {
        Ok(accepted) => (StatusCode::ACCEPTED, Json(accepted)).into_response(),
        Err(e) => map_cmd_err(e),
    }
}

async fn get_command(
    State(state): State<SyncDriveApiState>,
    Path((id, command_id)): Path<(String, String)>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    match ws.get_command(&command_id) {
        Some(cmd) => Json(cmd).into_response(),
        None => json_error(
            StatusCode::NOT_FOUND,
            "command_not_found",
            format!("command '{command_id}' not found"),
        ),
    }
}

async fn patch_settings(
    State(state): State<SyncDriveApiState>,
    Path(id): Path<String>,
    Json(patch): Json<SettingsPatchRequest>,
) -> Response {
    let ws = match ensure_workspace(&state, &id) {
        Ok(w) => w,
        Err(r) => return r,
    };
    match ws.patch_settings(patch) {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => map_cmd_err(e),
    }
}
