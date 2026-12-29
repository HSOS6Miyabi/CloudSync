//! Graph content publication. Session URLs are capabilities and must never
//! receive Graph authorization or appear in diagnostics.
use super::{segment, validate_name, Drive, Item};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use reqwest::{blocking::Response, header, Method, StatusCode};
use serde_json::{json, Value};
use std::{
    fs::{File, Metadata},
    io::{Read, Seek},
    time::Duration,
};

// All non-final fragments must be multiples of 320 KiB and under 60 MiB.
const CHUNK: u64 = 32 * 320 * 1024;

fn read_block(file: &mut File, size: u64) -> Result<Bytes> {
    let mut data = vec![0; size.min(CHUNK) as usize];
    file.read_exact(&mut data)?;
    Ok(data.into())
}

fn check_source(file: &File, before: &Metadata) -> Result<()> {
    let after = file.metadata()?;
    ensure!(
        after.len() == before.len() && after.modified()? == before.modified()?,
        "OneDrive upload source changed"
    );
    Ok(())
}

fn response_json(response: Response) -> Result<Value> {
    const LIMIT: u64 = 1024 * 1024;
    let mut data = Vec::new();
    response
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| anyhow::anyhow!("incomplete OneDrive upload response"))?;
    ensure!(
        data.len() as u64 <= LIMIT,
        "oversized OneDrive upload response"
    );
    serde_json::from_slice(&data).map_err(|_| anyhow::anyhow!("invalid OneDrive upload response"))
}

// Only sequential uploads are created here. An unexpected gap, an overlapping
// range, or a server offset beyond the attempted bytes cannot safely be resumed.
fn next_offset(status: &Value, total: u64) -> Result<u64> {
    let ranges = status["nextExpectedRanges"]
        .as_array()
        .context("missing OneDrive upload ranges")?;
    ensure!(ranges.len() == 1, "unexpected OneDrive upload gaps");
    let (start, end) = ranges[0]
        .as_str()
        .and_then(|s| s.split_once('-'))
        .context("invalid OneDrive upload range")?;
    let offset = start.parse::<u64>()?;
    ensure!(
        offset < total && (end.is_empty() || end.parse::<u64>()? == total - 1),
        "unexpected OneDrive upload range"
    );
    Ok(offset)
}

impl Drive {
    fn check_upload_target(&self, existing: Option<&Item>) -> Result<()> {
        if let Some(old) = existing {
            let now = self
                .get(&old.id)?
                .context("OneDrive upload target disappeared")?;
            ensure!(
                now.id == old.id
                    && now.etag == old.etag
                    && now.name == old.name
                    && now.parent_id == old.parent_id
                    && now.size == old.size
                    && !now.folder,
                "OneDrive upload target changed"
            );
        }
        Ok(())
    }

    pub(super) fn upload(
        &self,
        parent_id: &str,
        name: &str,
        existing: Option<&Item>,
        file: &mut File,
    ) -> Result<Item> {
        validate_name(name)?;
        ensure!(!parent_id.is_empty(), "missing OneDrive upload parent");
        let before = file.metadata()?;
        ensure!(before.is_file(), "OneDrive upload requires a regular file");
        file.rewind()?;
        let target = match existing {
            Some(old) => {
                ensure!(
                    !old.folder
                        && old.id != parent_id
                        && old.parent_id == parent_id
                        && old.name == name
                        && !old.etag.trim().is_empty()
                        && old.etag.trim() != "*",
                    "OneDrive replacement requires a matching file and eTag"
                );
                self.item_url(&old.id)
            }
            None => format!("{}:/{}:", self.item_url(parent_id), segment(name)),
        };
        let response = if before.len() <= CHUNK {
            let bytes = read_block(file, before.len())?;
            self.check_upload_target(existing)?;
            check_source(file, &before)?;
            // Content PUT defaults to replacing a namesake. Opt out explicitly,
            // including for empty files which have no uploadable byte ranges.
            let url = if existing.is_some() {
                format!("{target}/content")
            } else {
                format!("{target}/content?@microsoft.graph.conflictBehavior=fail")
            };
            self.http.request(Method::PUT, &url, |request| {
                let request = match existing {
                    Some(old) => request.header(header::IF_MATCH, &old.etag),
                    None => request.header(header::IF_NONE_MATCH, "*"),
                };
                request
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CONTENT_LENGTH, bytes.len())
                    .body(bytes.clone())
            })?
        } else {
            let url = format!("{target}/createUploadSession");
            self.check_upload_target(existing)?;
            let start = self
                .http
                .request(Method::POST, &url, |request| match existing {
                    Some(old) => request.header(header::IF_MATCH, &old.etag).json(&json!({})),
                    None => request.json(&json!({
                        "item": {"name": name, "@microsoft.graph.conflictBehavior": "fail"}
                    })),
                })?;
            ensure!(
                start.status() == StatusCode::OK,
                "OneDrive upload session creation failed ({})",
                start.status()
            );
            let session = response_json(start)?;
            let signed = session["uploadUrl"]
                .as_str()
                .context("missing OneDrive upload URL")?;
            match self.upload_fragments(signed, file, &before, existing) {
                Ok(response) => response,
                Err(err) => {
                    // Cancel only this private session, never the target item.
                    let _ = self.http.external(Method::DELETE, signed, |r| r);
                    return Err(err);
                }
            }
        };
        ensure!(
            matches!(response.status(), StatusCode::OK | StatusCode::CREATED),
            "OneDrive upload failed ({})",
            response.status()
        );
        let (item, verify) = self.receipt(response_json(response)?)?;
        ensure!(
            !item.folder
                && item.id != parent_id
                && item.parent_id == parent_id
                && item.name == name
                && item.size == before.len()
                && existing.is_none_or(|old| item.id == old.id),
            "OneDrive upload returned a different item or size"
        );
        if verify {
            let mut remote = blake3::Hasher::new();
            self.download(&item, 0, item.size, &mut remote)?;
            let mut source = blake3::Hasher::new();
            file.rewind()?;
            std::io::copy(file, &mut source)?;
            ensure!(
                source.finalize() == remote.finalize(),
                "OneDrive upload readback differs"
            );
        }
        check_source(file, &before)?;
        Ok(item)
    }

    fn upload_fragments(
        &self,
        signed: &str,
        file: &mut File,
        before: &Metadata,
        existing: Option<&Item>,
    ) -> Result<Response> {
        let total = before.len();
        let mut offset = 0;
        while offset < total {
            let data = read_block(file, total - offset)?;
            let next = offset + data.len() as u64;
            let range = format!("bytes {offset}-{}/{total}", next - 1);
            let mut retries = 0;
            loop {
                if next == total {
                    // If-Match applies to session creation. Recheck the
                    // revision immediately before the auto-committing PUT.
                    self.check_upload_target(existing)?;
                    check_source(file, before)?;
                }
                let result = self.http.external(Method::PUT, signed, |r| {
                    r.header(header::CONTENT_RANGE, &range)
                        .header(header::CONTENT_LENGTH, data.len())
                        .body(data.clone())
                });
                match result {
                    Ok(r) if matches!(r.status(), StatusCode::OK | StatusCode::CREATED) => {
                        ensure!(next == total, "premature OneDrive upload completion");
                        return Ok(r);
                    }
                    Ok(r) if r.status() == StatusCode::ACCEPTED => {
                        ensure!(
                            next_offset(&response_json(r)?, total)? == next,
                            "unexpected OneDrive upload position"
                        );
                        break;
                    }
                    Ok(r)
                        if !r.status().is_server_error()
                            && r.status() != StatusCode::RANGE_NOT_SATISFIABLE =>
                    {
                        bail!("OneDrive upload fragment failed ({})", r.status());
                    }
                    _ => {}
                }
                // Never replay an ambiguous commit blindly. Recover only from
                // a live session confirming exactly what remains to send.
                ensure!(retries < 2, "OneDrive upload retry limit reached");
                std::thread::sleep(Duration::from_millis(500 << retries));
                retries += 1;
                let status = self.http.external(Method::GET, signed, |r| r)?;
                ensure!(
                    status.status() == StatusCode::OK,
                    "OneDrive upload outcome unknown ({})",
                    status.status()
                );
                let resume = next_offset(&response_json(status)?, total)?;
                if resume == next {
                    break;
                }
                ensure!(resume == offset, "inconsistent OneDrive upload status");
            }
            offset = next;
        }
        bail!("missing OneDrive upload completion")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;

    fn fixture_item(tag: &str) -> Value {
        json!({
            "id":"item", "name":"data.bin", "size": CHUNK+1, "file":{},
            "eTag":tag, "parentReference":{"driveId":"drive","id":"root"},
            "lastModifiedDateTime":"2026-01-02T03:04:05Z"
        })
    }

    #[test]
    fn upload_session_separates_credentials_and_cancels_stale_replacement() -> Result<()> {
        use super::super::http::Http;
        use axum::{
            extract::DefaultBodyLimit,
            http::{HeaderMap, Uri},
            Json, Router,
        };
        use std::{
            collections::HashMap,
            io::SeekFrom,
            sync::{Arc, Mutex},
        };

        crate::remote_store::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let http = Http::new(&HashMap::from([
            ("test_endpoint".into(), format!("{origin}/v1.0")),
            ("access_token".into(), "test".into()),
        ]))?;
        let drive = Drive {
            http,
            drive_id: "drive".into(),
            root_id: "root".into(),
            drive_root_id: "root".into(),
        };
        let calls = Arc::new(Mutex::new(0));
        let received = calls.clone();
        let router = Router::new()
            .fallback(
                move |method: Method, uri: Uri, headers: HeaderMap, data: Bytes| {
                    let received = received.clone();
                    let signed = format!("{origin}/upload?token=private");
                    async move {
                        let mut count = received.lock().unwrap();
                        *count += 1;
                        let path = uri.path();
                        if path == "/upload" {
                            assert_eq!(uri.query(), Some("token=private"));
                            assert!(!headers.contains_key(header::AUTHORIZATION));
                        } else {
                            assert_eq!(headers[header::AUTHORIZATION], "Bearer test");
                        }
                        let (status, value) = match *count {
                            1 => {
                                assert_eq!(method, Method::POST);
                                assert_eq!(
                                    path,
                                    "/v1.0/drives/drive/items/root:/data.bin:/createUploadSession"
                                );
                                let body: Value = serde_json::from_slice(&data).unwrap();
                                assert_eq!(
                                    body["item"]["@microsoft.graph.conflictBehavior"],
                                    "fail"
                                );
                                assert_eq!(body["item"]["name"], "data.bin");
                                (StatusCode::OK, json!({"uploadUrl":signed}))
                            }
                            2 | 6 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(path, "/upload");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    "bytes 0-10485759/10485761"
                                );
                                assert_eq!(headers[header::CONTENT_LENGTH], "10485760");
                                assert_eq!(data.len(), CHUNK as usize);
                                assert!(data.iter().all(|b| *b == 0));
                                (
                                    StatusCode::ACCEPTED,
                                    json!({"nextExpectedRanges":["10485760-"]}),
                                )
                            }
                            3 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(path, "/upload");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    "bytes 10485760-10485760/10485761"
                                );
                                assert_eq!(headers[header::CONTENT_LENGTH], "1");
                                assert_eq!(data.as_ref(), b"!");
                                (StatusCode::CREATED, fixture_item("\"v1\""))
                            }
                            4 | 7 | 9 => {
                                assert_eq!(method, Method::GET);
                                assert_eq!(path, "/v1.0/drives/drive/items/item");
                                let tag = if *count == 4 { "\"v1\"" } else { "\"v2\"" };
                                (StatusCode::OK, fixture_item(tag))
                            }
                            5 => {
                                assert_eq!(method, Method::POST);
                                assert_eq!(
                                    path,
                                    "/v1.0/drives/drive/items/item/createUploadSession"
                                );
                                assert_eq!(headers[header::IF_MATCH], "\"v1\"");
                                (StatusCode::OK, json!({"uploadUrl":signed}))
                            }
                            8 => {
                                assert_eq!(method, Method::DELETE);
                                assert_eq!(path, "/upload");
                                (StatusCode::OK, json!({}))
                            }
                            _ => panic!("unexpected upload request"),
                        };
                        (status, Json(value))
                    }
                },
            )
            .layer(DefaultBodyLimit::max(CHUNK as usize));
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });

        let mut source = tempfile::tempfile()?;
        source.seek(SeekFrom::Start(CHUNK))?;
        source.write_all(b"!")?;
        let item = drive.upload("root", "data.bin", None, &mut source)?;
        assert_eq!(item.etag, "\"v1\"");
        for expected_calls in [8, 9] {
            let err = drive
                .upload("root", "data.bin", Some(&item), &mut source)
                .unwrap_err();
            assert!(err.to_string().contains("target changed"));
            assert_eq!(*calls.lock().unwrap(), expected_calls);
            source.set_len(0)?;
        }
        Ok(())
    }

    #[test]
    fn fragment_source_is_bounded_and_detects_changes() -> Result<()> {
        let mut f = tempfile::tempfile()?;
        f.set_len(CHUNK + 1)?;
        let before = f.metadata()?;
        assert_eq!(read_block(&mut f, before.len())?.len() as u64, CHUNK);
        assert_eq!(read_block(&mut f, 1)?.len(), 1);
        assert!(read_block(&mut f, 1).is_err());
        check_source(&f, &before)?;
        f.write_all(&[1])?;
        assert!(check_source(&f, &before).is_err());
        Ok(())
    }

    #[test]
    fn accept_only_a_single_remaining_suffix() {
        for valid in ["16-", "16-31"] {
            assert_eq!(
                next_offset(&json!({"nextExpectedRanges": [valid]}), 32).unwrap(),
                16
            );
        }
        for invalid in [
            json!([]),
            json!(["16-17", "19-"]),
            json!(["32-"]),
            json!(["bad"]),
            json!(["16-10"]),
            json!(["16-32"]),
            json!([16]),
        ] {
            assert!(next_offset(&json!({"nextExpectedRanges": invalid}), 32).is_err());
        }
    }
}
