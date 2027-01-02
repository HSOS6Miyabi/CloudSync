//! Browser control plane (multipart uploads) plus full Web File Server
//! endpoints: /_cloudsync/info, /_cloudsync/search, /_cloudsync/file,
//! /_cloudsync/thumb, /_cloudsync/zip, /_cloudsync/share(s), and /s/{token}.
use super::*;
use bytes::Bytes;
use futures_util::TryStreamExt;
use serde_json::json;
use std::collections::VecDeque;
use tokio::sync::mpsc;

pub(super) const MAX_TEXT_EDIT_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const MAX_THUMB_BYTES: u64 = 25 * 1024 * 1024;
const SEARCH_MAX_DEPTH: usize = 16;
const SEARCH_MAX_VISITED: usize = 5_000;
const SEARCH_MAX_RESULTS: usize = 200;

#[derive(serde::Deserialize)]
struct Action {
    op: String,
    path: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    n: i32,
    #[serde(default)]
    len: u64,
    size: Option<u64>,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    resumable: bool,
    #[serde(default)]
    verify_tags: bool,
}

pub(super) async fn control(db: &Backend, req: Request) -> Response {
    let Ok(Query(a)) = Query::<Action>::try_from_uri(req.uri()) else {
        return Code::BAD_REQUEST.into_response();
    };
    if !valid(&a.path) || temporary(&a.path) {
        return Code::BAD_REQUEST.into_response();
    }
    let Ok(p) = db.path(&a.path) else {
        return Code::BAD_REQUEST.into_response();
    };
    let j = &db.3.parts;
    let mode = db.3.upload_mode;
    let require_direct = mode == UploadMode::Direct;
    let direct = mode != UploadMode::Proxy && db.3.native.is_some();
    if (require_direct && a.op == "relay")
        || (!direct && matches!(a.op.as_str(), "sign" | "receipt"))
    {
        return Code::FORBIDDEN.into_response();
    }
    if a.op == "begin" {
        let dest = p.clone();
        match db.call(move |s| stat(s, &dest)).await {
            Ok(None) => (),
            Ok(Some(_)) => return Code::PRECONDITION_FAILED.into_response(),
            Err(_) => return Code::BAD_GATEWAY.into_response(),
        }
        if !direct
            && (a.size.is_some_and(|size| size < 5 * 1024 * 1024)
                || db.3.native.is_none() && !a.resumable)
        {
            return Json(json!({"stream":true})).into_response();
        }
        return match db.begin(&a.path).await {
            Ok(id) => {
                // The storage does not accept every name directly.
                let direct = direct && j.get(&id, &a.path).is_ok_and(|u| u.remote.is_some());
                if require_direct && !direct {
                    let _ = j.remove(&id);
                    return Code::UNPROCESSABLE_ENTITY.into_response();
                }
                Json(json!({"id":id,"direct":direct,"requireDirect":require_direct})).into_response()
            }
            Err(_) => Code::BAD_GATEWAY.into_response(),
        };
    }
    let exclusive = matches!(a.op.as_str(), "finish" | "abort");
    let gate = j.gate(&a.id);
    let _write = if exclusive {
        Some(gate.write().await)
    } else {
        None
    };
    let _read = if exclusive {
        None
    } else {
        Some(gate.read().await)
    };
    let Ok(u) = j.get(&a.id, &a.path) else {
        return Code::NOT_FOUND.into_response();
    };

    match process(db, &u, p, a, req).await {
        Ok(value) => Json(value).into_response(),
        Err(e) if e.is::<stream::DestinationChanged>() => Code::CONFLICT.into_response(),
        Err(_) => Code::BAD_GATEWAY.into_response(),
    }
}

async fn process(
    db: &Backend,
    u: &parts::Session,
    p: String,
    a: Action,
    req: Request,
) -> Result<serde_json::Value> {
    use anyhow::Context;
    let j = &db.3.parts;
    match a.op.as_str() {
        "status" => {
            let records = j.parts(&a.id)?;
            let parts: std::collections::BTreeMap<_, _> =
                records.iter().map(|(n, p)| (*n, p.len)).collect();
            let tags: std::collections::BTreeMap<_, _> =
                records.iter().map(|(n, p)| (*n, &p.tag)).collect();
            Ok(json!({
                "parts": parts, "tags": tags,
                "direct": u.remote.is_some() && db.3.upload_mode != UploadMode::Proxy,
                "requireDirect": db.3.upload_mode == UploadMode::Direct
            }))
        }
        "abort" => {
            db.abort(u).await?;
            Ok(json!({}))
        }
        "finish" => {
            let records = j.parts(&a.id)?;
            let total = records
                .values()
                .try_fold(0u64, |acc, p| acc.checked_add(p.len))
                .context("upload size overflow")?;
            ensure!(
                (1..=10000).contains(&a.n) && records.len() == a.n as usize && total == a.len,
                "incomplete upload"
            );
            if a.verify_tags {
                let max = (records.len() * 520 + 2).min(4 << 20);
                let bytes = axum::body::to_bytes(req.into_body(), max).await?;
                let tags: Vec<String> = serde_json::from_slice(&bytes)?;
                ensure!(
                    tags.iter().eq(records.values().map(|p| &p.tag)),
                    stream::DestinationChanged
                );
            }
            let mut list = vec![];
            for (i, (n, part)) in records.into_iter().enumerate() {
                ensure!(n == i as i32 + 1, "missing part");
                list.push((n, part.tag))
            }
            db.assemble(u, &list, stream::Publication::Create).await?;
            Ok(json!({}))
        }
        op => {
            ensure!(
                (1..=10000).contains(&a.n) && (a.len > 0 || a.n == 1) && a.len <= parts::MAX_PART,
                "invalid part"
            );
            match op {
                "sign" => {
                    let native = db.3.native.as_ref().context("direct upload unavailable")?;
                    let remote = u.remote.as_ref().context("no native session")?;
                    let url = native.sign_part(&p, remote, a.n, a.len).await?;
                    Ok(json!({"url":url}))
                }
                "receipt" => {
                    let tag = native::unquote(&a.tag);
                    j.receipt(u, a.n, &tag, a.len)?;
                    Ok(json!({"tag": tag}))
                }
                "relay" => {
                    let cl = req.headers().get_all(header::CONTENT_LENGTH);
                    let len = if cl.iter().count() == 1 {
                        req.headers()
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                    } else {
                        None
                    };
                    ensure!(len == Some(a.len), "length required");
                    let stream =
                        s3s::Body::http_body_unsync(req.into_body()).map_err(std::io::Error::other);
                    let tag = db
                        .part(
                            u,
                            a.n,
                            Some(s3s::dto::StreamingBlob::wrap(stream)),
                            len,
                            None,
                        )
                        .await?;
                    Ok(json!({"tag": tag}))
                }
                _ => anyhow::bail!("invalid operation"),
            }
        }
    }
}

/// Classify a file path into `(mime_type, safe_inline)`.
/// Active web content (.html/.htm/.xhtml/.svg/.js/.mjs/.cjs) is ALWAYS forced
/// to attachment to prevent inline script execution.
pub(super) fn mime_for_path(name: &str) -> (&'static str, bool) {
    let ext = name
        .rsplit_once('.')
        .map(|x| x.1.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        // Active content: never allow inline rendering.
        "html" | "htm" | "xhtml" | "svg" | "svgz" | "js" | "mjs" | "cjs" => {
            ("application/octet-stream", false)
        }
        // Safe raster images
        "png" => ("image/png", true),
        "jpg" | "jpeg" => ("image/jpeg", true),
        "webp" => ("image/webp", true),
        "gif" => ("image/gif", true),
        "bmp" => ("image/bmp", true),
        "ico" => ("image/x-icon", true),
        "avif" => ("image/avif", true),
        // Video
        "mp4" | "m4v" => ("video/mp4", true),
        "webm" => ("video/webm", true),
        "mov" => ("video/quicktime", true),
        "ogv" => ("video/ogg", true),
        // Audio
        "mp3" => ("audio/mpeg", true),
        "wav" => ("audio/wav", true),
        "ogg" | "opus" => ("audio/ogg", true),
        "m4a" => ("audio/mp4", true),
        "flac" => ("audio/flac", true),
        "aac" => ("audio/aac", true),
        // PDF
        "pdf" => ("application/pdf", true),
        // Text & code (rendered as plain text or JSON, never HTML)
        "json" => ("application/json; charset=utf-8", true),
        "csv" => ("text/csv; charset=utf-8", true),
        "txt" | "md" | "markdown" | "yaml" | "yml" | "toml" | "ini" | "cfg" | "conf" | "log"
        | "tsv" | "xml" | "css" | "py" | "rs" | "go" | "java" | "kt" | "c" | "cc" | "cpp"
        | "h" | "hpp" | "sh" | "bat" | "ps1" | "sql" | "ts" | "tsx" | "jsx" | "vue" | "svelte" => {
            ("text/plain; charset=utf-8", true)
        }
        _ => ("application/octet-stream", false),
    }
}

pub(super) fn is_thumb_image(name: &str) -> bool {
    matches!(
        name.rsplit_once('.')
            .map(|x| x.1.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp")
    )
}

pub(super) fn content_disposition(name: &str, inline: bool) -> String {
    let kind = if inline { "inline" } else { "attachment" };
    let leaf = name.rsplit('/').next().unwrap_or(name);
    let ascii: String = leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded = percent_encoding::utf8_percent_encode(leaf, percent_encoding::NON_ALPHANUMERIC);
    format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

pub(super) fn query_value(uri: &axum::http::Uri, key: &str) -> Option<String> {
    let q = uri.query()?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(
                    percent_encoding::percent_decode_str(&v.replace('+', " "))
                        .decode_utf8()
                        .ok()?
                        .into_owned(),
                );
            }
        } else if pair == key {
            return Some(String::new());
        }
    }
    None
}

pub(super) fn parse_byte_range(raw: &str, total: u64) -> Option<(u64, u64)> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}

/// Apply safe inline preview or forced attachment headers onto a response.
pub(super) fn apply_preview_headers(res: &mut Response, name: &str, force_download: bool) {
    let (mime, inline_safe) = mime_for_path(name);
    let inline = !force_download && inline_safe;
    if inline {
        if let Ok(v) = mime.parse() {
            res.headers_mut().insert(header::CONTENT_TYPE, v);
        }
    } else if !inline_safe {
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            "application/octet-stream".parse().unwrap(),
        );
    }
    if let Ok(v) = content_disposition(name, inline).parse() {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    res.headers_mut()
        .insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
}

pub(super) async fn info_handler(app: &App, admin: bool) -> Response {
    let quota = {
        let cached = app
            .quota_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some((at, report)) = cached {
            if at.elapsed().as_secs() < 30 {
                report
            } else {
                refresh_quota(app).await
            }
        } else {
            refresh_quota(app).await
        }
    };
    let body = json!({
        "source": app.source_kind,
        "backend": app.backend_name,
        "prefix": app.db.1,
        "authenticated": admin,
        "preprocess": app.db.3.preprocess.summary_json(),
        "quota": quota,
    });
    Json(body).into_response()
}

async fn refresh_quota(app: &App) -> Option<serde_json::Value> {
    let root = app.quota_root.clone();
    let storage = app.quota_storage.clone();
    let state = app.state_dir.clone();
    let res = cloudsync_base::transfer::dispatch::spawn(move || {
        let report = if let Some(cfg_path) = storage.as_deref() {
            crate::vfs_mount::capacity::report_storage_with_state(
                cfg_path,
                root.as_deref(),
                Some(state.as_path()),
            )
        } else {
            crate::vfs_mount::capacity::report_with_state(
                root.as_deref(),
                None,
                Some(state.as_path()),
            )
        };
        serde_json::to_value(report).ok()
    })
    .await
    .ok()
    .flatten();
    *app.quota_cache.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((std::time::Instant::now(), res.clone()));
    res
}

#[derive(serde::Serialize)]
struct SearchResult {
    name: String,
    path: String,
    dir: bool,
    size: u64,
    mtime: u64,
}

#[derive(serde::Deserialize)]
pub(super) struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    path: String,
}

pub(super) async fn search_handler(app: &App, q: SearchQuery) -> Response {
    let needle = q.q.trim().to_lowercase();
    if needle.is_empty() {
        return Json(json!({ "results": [], "truncated": false })).into_response();
    }
    let base_rel = q.path.trim_matches('/').to_owned();
    if !base_rel.is_empty() && (!valid(&base_rel) || temporary(&base_rel)) {
        return Code::BAD_REQUEST.into_response();
    }
    let Ok(base_key) = app.db.path(&base_rel) else {
        return Code::BAD_REQUEST.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let result = app
        .db
        .call(move |store| {
            let mut queue = VecDeque::new();
            queue.push_back((base_key.clone(), base_rel.clone(), 0usize));
            let mut visited = 0usize;
            let mut truncated = false;
            let mut results = Vec::new();
            let prefix_len = if base_key.is_empty() {
                0
            } else {
                base_key.len() + 1
            };
            while let Some((dir_key, dir_rel, depth)) = queue.pop_front() {
                if depth > SEARCH_MAX_DEPTH {
                    truncated = true;
                    continue;
                }
                let list = pp.list_logical(store, &dir_key).unwrap_or_default();
                for (child_key, st) in list {
                    visited += 1;
                    if visited > SEARCH_MAX_VISITED {
                        truncated = true;
                        break;
                    }
                    let name = child_key
                        .rsplit('/')
                        .next()
                        .unwrap_or(&child_key)
                        .to_owned();
                    let rel = if dir_rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{dir_rel}/{name}")
                    };
                    let _ = prefix_len;
                    if name.to_lowercase().contains(&needle) {
                        results.push(SearchResult {
                            name,
                            path: rel.clone(),
                            dir: !st.file,
                            size: st.size,
                            mtime: time(&st)
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                        });
                        if results.len() >= SEARCH_MAX_RESULTS {
                            truncated = true;
                            break;
                        }
                    }
                    if !st.file && depth < SEARCH_MAX_DEPTH {
                        queue.push_back((child_key, rel, depth + 1));
                    }
                }
                if truncated && (visited > SEARCH_MAX_VISITED || results.len() >= SEARCH_MAX_RESULTS)
                {
                    break;
                }
            }
            Ok((results, truncated))
        })
        .await;
    match result {
        Ok((results, truncated)) => {
            Json(json!({ "results": results, "truncated": truncated })).into_response()
        }
        Err(_) => Code::BAD_GATEWAY.into_response(),
    }
}

pub(super) async fn text_get_handler(app: &App, rel: &str) -> Response {
    let rel = rel.trim_matches('/');
    if rel.is_empty() || !valid(rel) || temporary(rel) {
        return Code::BAD_REQUEST.into_response();
    }
    let Ok(p) = app.db.path(rel) else {
        return Code::BAD_REQUEST.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let res = app
        .db
        .call(move |store| {
            let Some(st) = pp.stat_logical(store, &p)? else {
                return Ok(Err(Code::NOT_FOUND));
            };
            if !st.file {
                return Ok(Err(Code::BAD_REQUEST));
            }
            if st.size > MAX_TEXT_EDIT_BYTES {
                return Ok(Err(Code::PAYLOAD_TOO_LARGE));
            }
            let bytes = pp.read_logical_range(store, &p, 0, st.size)?;
            match String::from_utf8(bytes.to_vec()) {
                Ok(text) => Ok(Ok(text)),
                Err(_) => Ok(Err(Code::UNSUPPORTED_MEDIA_TYPE)),
            }
        })
        .await;
    match res {
        Ok(Ok(text)) => (
            Code::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response(),
        Ok(Err(code)) => code.into_response(),
        Err(_) => Code::BAD_GATEWAY.into_response(),
    }
}

pub(super) async fn text_put_handler(app: &App, rel: &str, req: Request) -> Response {
    let rel = rel.trim_matches('/');
    if rel.is_empty() || !valid(rel) || temporary(rel) {
        return Code::BAD_REQUEST.into_response();
    }
    let Ok(p) = app.db.path(rel) else {
        return Code::BAD_REQUEST.into_response();
    };
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), MAX_TEXT_EDIT_BYTES as usize).await
    else {
        return Code::PAYLOAD_TOO_LARGE.into_response();
    };
    if std::str::from_utf8(&bytes).is_err() {
        return Code::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let mut pipe = stream::Pipe::start(
        app.db.clone(),
        p,
        Some(bytes.len() as u64),
        stream::Publication::Replace,
    );
    if pipe.push(&bytes).await.is_err() {
        return Code::BAD_GATEWAY.into_response();
    }
    match pipe.finish(None).await {
        Ok((st, _)) => Json(json!({ "ok": true, "size": st.size })).into_response(),
        Err(_) => Code::BAD_GATEWAY.into_response(),
    }
}

pub(super) async fn thumb_handler(app: &App, rel: &str) -> Response {
    let rel = rel.trim_matches('/');
    if rel.is_empty() || !valid(rel) || temporary(rel) || !is_thumb_image(rel) {
        return Code::BAD_REQUEST.into_response();
    }
    let Ok(p) = app.db.path(rel) else {
        return Code::BAD_REQUEST.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let stat_res = app
        .db
        .call({
            let p = p.clone();
            let pp = pp.clone();
            move |store| pp.stat_logical(store, &p)
        })
        .await;
    let st = match stat_res {
        Ok(Some(st)) if st.file => st,
        Ok(_) => return Code::NOT_FOUND.into_response(),
        Err(_) => return Code::BAD_GATEWAY.into_response(),
    };
    if st.size > MAX_THUMB_BYTES {
        return Code::PAYLOAD_TOO_LARGE.into_response();
    }
    let (mime, _) = mime_for_path(rel);
    stream_file_response(&app.db, p, st.size, None, mime, rel, false).await
}

#[derive(serde::Deserialize)]
pub(super) struct ZipBody {
    paths: Vec<String>,
}

pub(super) async fn zip_post_handler(app: &App, req: Request) -> Response {
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return Code::PAYLOAD_TOO_LARGE.into_response();
    };
    let Ok(body) = serde_json::from_slice::<ZipBody>(&bytes) else {
        return Code::BAD_REQUEST.into_response();
    };
    if body.paths.is_empty() || body.paths.len() > zip_stream::MAX_ENTRIES {
        return Code::BAD_REQUEST.into_response();
    }
    stream_zip_response(&app.db, body.paths, "cloudsync-archive.zip").await
}

pub(super) async fn zip_get_handler(app: &App, rel: &str) -> Response {
    let trimmed = rel.trim_matches('/');
    let name = trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}.zip"))
        .unwrap_or_else(|| "cloudsync-archive.zip".into());
    stream_zip_response(&app.db, vec![trimmed.to_owned()], &name).await
}

async fn stream_zip_response(db: &Backend, requested: Vec<String>, filename: &str) -> Response {
    // Validate every requested path up front before starting the stream.
    let mut roots = Vec::with_capacity(requested.len());
    for raw in requested {
        let rel = raw.trim_matches('/');
        if !rel.is_empty() {
            if zip_stream::validate_entry_name(rel, false).is_err()
                || !valid(rel)
                || temporary(rel)
            {
                return Code::BAD_REQUEST.into_response();
            }
        }
        let Ok(key) = db.path(rel) else {
            return Code::BAD_REQUEST.into_response();
        };
        roots.push((rel.to_owned(), key));
    }

    // Collect metadata entries with strict entry count bound.
    let db_collect = db.clone();
    let pp = db.3.preprocess.clone();
    let collected = db_collect
        .call(move |store| {
            let mut entries: Vec<(String, String, bool, u64, u64)> = Vec::new();
            let mut queue = VecDeque::new();
            for (rel, key) in roots {
                let Some(st) = pp.stat_logical(store, &key)? else {
                    continue;
                };
                let zip_name = if rel.is_empty() {
                    String::new()
                } else {
                    rel.rsplit('/').next().unwrap_or(&rel).to_owned()
                };
                if st.file {
                    if !zip_name.is_empty() {
                        let mtime = time(&st)
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        entries.push((zip_name, key, false, mtime, st.size));
                    }
                } else {
                    queue.push_back((zip_name, key));
                }
                if entries.len() >= zip_stream::MAX_ENTRIES {
                    break;
                }
            }
            while let Some((zdir, dkey)) = queue.pop_front() {
                if entries.len() >= zip_stream::MAX_ENTRIES {
                    break;
                }
                let kids = pp.list_logical(store, &dkey).unwrap_or_default();
                if kids.is_empty() && !zdir.is_empty() {
                    entries.push((zdir, dkey, true, 0, 0));
                    continue;
                }
                for (ckey, st) in kids {
                    if entries.len() >= zip_stream::MAX_ENTRIES {
                        break;
                    }
                    let leaf = ckey.rsplit('/').next().unwrap_or(&ckey);
                    let child_z = if zdir.is_empty() {
                        leaf.to_owned()
                    } else {
                        format!("{zdir}/{leaf}")
                    };
                    if st.file {
                        let mtime = time(&st)
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        entries.push((child_z, ckey, false, mtime, st.size));
                    } else {
                        queue.push_back((child_z, ckey));
                    }
                }
            }
            Ok(entries)
        })
        .await;
    let Ok(entries) = collected else {
        return Code::BAD_GATEWAY.into_response();
    };
    if entries.is_empty() {
        return Code::NOT_FOUND.into_response();
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let db_stream = db.clone();
    tokio::spawn(async move {
        let mut z = zip_stream::ZipEmitter::new(tx);
        for (zip_name, key, is_dir, mtime, size) in entries {
            if is_dir {
                if z.add_dir(&zip_name, mtime).await.is_err() {
                    return;
                }
                continue;
            }
            let Ok(mut fh) = z.begin_file(&zip_name, mtime, size).await else {
                return;
            };
            let verifier = super::preprocess::SplitVerifier::default();
            let mut offset = 0u64;
            while offset < size {
                let len = (size - offset).min(zip_stream::CHUNK_SIZE as u64);
                let pp = db_stream.3.preprocess.clone();
                let k = key.clone();
                let proof = verifier.clone();
                let chunk_res = db_stream
                    .call(move |store| pp.read_stream_range(store, &k, offset, len, &proof))
                    .await;
                let Ok(bytes) = chunk_res else {
                    return;
                };
                if bytes.is_empty() {
                    break;
                }
                offset += bytes.len() as u64;
                if z.write_chunk(&mut fh, Bytes::from(bytes)).await.is_err() {
                    return;
                }
            }
            if z.end_file(fh).await.is_err() {
                return;
            }
        }
        let _ = z.finish().await;
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut res = Response::new(Body::from_stream(stream));
    res.headers_mut()
        .insert(header::CONTENT_TYPE, "application/zip".parse().unwrap());
    if let Ok(cd) = content_disposition(filename, false).parse() {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    res
}

async fn stream_file_response(
    db: &Backend,
    key: String,
    total_size: u64,
    range: Option<(u64, u64)>,
    mime: &str,
    display_name: &str,
    force_download: bool,
) -> Response {
    let (start, end, status) = match range {
        Some((s, e)) => (s, e, Code::PARTIAL_CONTENT),
        None => (0, total_size.saturating_sub(1), Code::OK),
    };
    let length = if total_size == 0 {
        0
    } else {
        end - start + 1
    };
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let db_s = db.clone();
    tokio::spawn(async move {
        let mut offset = start;
        let mut left = length;
        let verifier = super::preprocess::SplitVerifier::default();
        while left > 0 {
            let chunk = left.min(zip_stream::CHUNK_SIZE as u64);
            let pp = db_s.3.preprocess.clone();
            let k = key.clone();
            let proof = verifier.clone();
            let res = db_s
                .call(move |store| pp.read_stream_range(store, &k, offset, chunk, &proof))
                .await;
            match res {
                Ok(data) if !data.is_empty() => {
                    let n = data.len() as u64;
                    offset += n;
                    left = left.saturating_sub(n);
                    if tx.send(Ok(Bytes::from(data))).await.is_err() {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(e.to_string())))
                        .await;
                    break;
                }
            }
        }
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut res = Response::new(Body::from_stream(stream));
    *res.status_mut() = status;
    if let Ok(v) = mime.parse() {
        res.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    res.headers_mut()
        .insert(header::CONTENT_LENGTH, length.to_string().parse().unwrap());
    res.headers_mut()
        .insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    if status == Code::PARTIAL_CONTENT {
        res.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total_size}").parse().unwrap(),
        );
    }
    apply_preview_headers(&mut res, display_name, force_download);
    res
}

#[derive(serde::Deserialize)]
struct ShareCreateBody {
    path: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    max_downloads: Option<u64>,
    #[serde(default)]
    allow_zip: bool,
}

pub(super) async fn share_create_handler(app: &App, req: Request) -> Response {
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 16 * 1024).await else {
        return Code::PAYLOAD_TOO_LARGE.into_response();
    };
    let Ok(body) = serde_json::from_slice::<ShareCreateBody>(&bytes) else {
        return Code::BAD_REQUEST.into_response();
    };
    let Ok(clean) = share::validate_share_path(&body.path) else {
        return Code::BAD_REQUEST.into_response();
    };
    let Ok(key) = app.db.path(&clean) else {
        return Code::BAD_REQUEST.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let st = match app
        .db
        .call(move |store| pp.stat_logical(store, &key))
        .await
    {
        Ok(Some(st)) => st,
        Ok(None) => return Code::NOT_FOUND.into_response(),
        Err(_) => return Code::BAD_GATEWAY.into_response(),
    };
    match app.shares.create(share::CreateRequest {
        path: clean,
        is_dir: !st.file,
        ttl_secs: body.ttl_secs,
        password: body.password,
        max_downloads: body.max_downloads,
        allow_zip: body.allow_zip,
    }).await {
        Ok(created) => (Code::CREATED, Json(created)).into_response(),
        Err(_) => Code::BAD_REQUEST.into_response(),
    }
}

pub(super) async fn share_list_handler(app: &App) -> Response {
    Json(app.shares.list()).into_response()
}

pub(super) async fn share_delete_handler(app: &App, id: &str) -> Response {
    if id.is_empty() {
        return Code::BAD_REQUEST.into_response();
    }
    match app.shares.revoke(id) {
        Ok(true) => Code::NO_CONTENT.into_response(),
        Ok(false) => Code::NOT_FOUND.into_response(),
        Err(_) => Code::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) async fn share_access_handler(
    app: &App,
    token: &str,
    subpath_raw: &str,
    req: Request,
) -> Response {
    let uri = req.uri().clone();
    let method = req.method().clone();
    let want_json = query_value(&uri, "json").is_some_and(|v| v == "1" || v == "true");
    let want_dl = query_value(&uri, "download").is_some_and(|v| v == "1" || v == "true");
    let want_zip = query_value(&uri, "zip").is_some_and(|v| v == "1" || v == "true");
    let range_hdr = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut pwd = req
        .headers()
        .get("x-share-password")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            req.headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned)
        })
        .or_else(|| query_value(&uri, "pwd"));
    if pwd.is_none() && method == axum::http::Method::POST {
        let ct = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Ok(body) = axum::body::to_bytes(req.into_body(), 4096).await {
            if ct.contains("application/json") {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                    pwd = v.get("pwd").and_then(|x| x.as_str()).map(str::to_owned);
                }
            } else if let Ok(s) = std::str::from_utf8(&body) {
                for pair in s.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "pwd" {
                            pwd = percent_encoding::percent_decode_str(&v.replace('+', " "))
                                .decode_utf8()
                                .ok()
                                .map(|c| c.into_owned());
                        }
                    }
                }
            }
        }
    }

    let grant = match app.shares.authorize(token, pwd.as_deref()).await {
        Ok(v) => v,
        Err(err @ (share::ShareError::PasswordRequired | share::ShareError::WrongPassword)) => {
            if want_json {
                let msg = if err == share::ShareError::PasswordRequired {
                    "password_required"
                } else {
                    "wrong_password"
                };
                return (err.status(), Json(json!({ "error": msg }))).into_response();
            }
            let msg = if err == share::ShareError::WrongPassword {
                Some("密码错误，请重试")
            } else {
                None
            };
            return (err.status(), Html(share::render_password_prompt(token, msg))).into_response();
        }
        Err(err) => return err.status().into_response(),
    };
    let view = &grant.view;

    let Ok(sub_decoded) = percent_encoding::percent_decode_str(subpath_raw).decode_utf8() else {
        return Code::BAD_REQUEST.into_response();
    };
    let Ok(target_rel) = share::resolve_subpath(&view.path, view.is_dir, &sub_decoded) else {
        return Code::FORBIDDEN.into_response();
    };
    let Ok(target_key) = app.db.path(&target_rel) else {
        return Code::FORBIDDEN.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let st = match app
        .db
        .call({
            let k = target_key.clone();
            move |store| pp.stat_logical(store, &k)
        })
        .await
    {
        Ok(Some(st)) => st,
        Ok(None) => return Code::NOT_FOUND.into_response(),
        Err(_) => return Code::BAD_GATEWAY.into_response(),
    };

    if !st.file {
        if want_zip {
            if !view.allow_zip {
                return Code::FORBIDDEN.into_response();
            }
            if let Err(err) = app.shares.consume(&grant) {
                return err.status().into_response();
            }
            let name = target_rel
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s}.zip"))
                .unwrap_or_else(|| "shared.zip".into());
            return stream_zip_response(&app.db, vec![target_rel], &name).await;
        }
        let pp = app.db.3.preprocess.clone();
        let list_res = app
            .db
            .call(move |store| pp.list_logical(store, &target_key))
            .await;
        let Ok(children_list) = list_res else {
            return Code::BAD_GATEWAY.into_response();
        };
        if want_json {
            let items: Vec<serde_json::Value> = children_list
                .into_iter()
                .map(|(k, s)| {
                    let name = k.rsplit('/').next().unwrap_or(&k).to_owned();
                    json!({
                        "name": name,
                        "dir": !s.file,
                        "size": s.size,
                        "mtime": time(&s).duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
                    })
                })
                .collect();
            return Json(json!({ "path": sub_decoded.trim_matches('/'), "items": items }))
                .into_response();
        }
        let items: Vec<(String, bool, u64)> = children_list
            .into_iter()
            .map(|(k, s)| {
                let name = k.rsplit('/').next().unwrap_or(&k).to_owned();
                (name, !s.file, s.size)
            })
            .collect();
        return Html(share::render_dir_html(
            token,
            sub_decoded.trim_matches('/'),
            view.allow_zip,
            pwd.as_deref(),
            &items,
        ))
        .into_response();
    }

    let range = match range_hdr.as_deref() {
        Some(raw) => match parse_byte_range(raw, st.size) {
            Some(r) => Some(r),
            None => {
                return (
                    Code::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{}", st.size))],
                )
                    .into_response();
            }
        },
        None => None,
    };
    let consume = method != axum::http::Method::HEAD
        && range.is_none_or(|(start, _)| start == 0);
    if consume {
        if let Err(err) = app.shares.consume(&grant) {
            return err.status().into_response();
        }
    }
    let name = target_rel.rsplit('/').next().unwrap_or("file");
    let (mime, _) = mime_for_path(name);
    if method == axum::http::Method::HEAD {
        let mut res = Response::new(Body::empty());
        res.headers_mut()
            .insert(header::CONTENT_LENGTH, st.size.to_string().parse().unwrap());
        apply_preview_headers(&mut res, name, want_dl);
        return res;
    }
    stream_file_response(&app.db, target_key, st.size, range, mime, name, want_dl).await
}
