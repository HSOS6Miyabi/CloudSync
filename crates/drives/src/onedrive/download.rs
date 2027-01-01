//! Graph authenticates /content and redirects to a short-lived download URL.
//! Only the second request carries Range. Never forward Graph credentials.
use super::{
    hashes::{FileHashes, Verifier, VerifyingWriter},
    Drive, Item,
};
use anyhow::{anyhow, ensure, Context, Result};
use reqwest::{
    header::{self, HeaderMap, HeaderName},
    Method, StatusCode,
};
use std::io::{Read, Write};
use zeroize::Zeroizing;

fn single(headers: &HeaderMap, name: HeaderName) -> Result<Option<&str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().map(|v| v.to_str()).transpose()?;
    ensure!(
        values.next().is_none(),
        "duplicate OneDrive download header"
    );
    Ok(value)
}

fn copy_exact(mut body: impl Read, out: &mut impl Write, mut left: u64) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        // Probe for excess bytes at EOF. A failing reader may expose a signed
        // URL in its error, so keep only the local writer's diagnostics.
        let limit = left.saturating_add(1).min(buf.len() as u64) as usize;
        let n = body
            .read(&mut buf[..limit])
            .map_err(|_| anyhow!("OneDrive download interrupted"))?;
        if n == 0 {
            ensure!(left == 0, "short OneDrive download");
            return Ok(());
        }
        left = left
            .checked_sub(n as u64)
            .context("oversize OneDrive download")?;
        out.write_all(&buf[..n])?;
    }
}

impl Drive {
    pub(super) fn check_download_version(&self, item: &Item) -> Result<FileHashes> {
        let current = self.get(&item.id)?.context("OneDrive file disappeared")?;
        ensure!(
            !current.folder
                && current.id == item.id
                && current.etag == item.etag
                && current.size == item.size
                && current.name == item.name
                && current.parent_id == item.parent_id,
            "OneDrive file changed during download"
        );
        item.hashes.merge(&current.hashes)
    }

    /// Write to an unpublished stage. Discard the bytes if any check fails,
    /// including native Graph content hash verification and the metadata
    /// comparison after EOF.
    pub(super) fn download(
        &self,
        item: &Item,
        offset: u64,
        len: u64,
        out: &mut impl Write,
    ) -> Result<()> {
        ensure!(
            !item.folder && !item.etag.is_empty(),
            "expected a versioned OneDrive file"
        );
        ensure!(
            offset <= item.size && len <= item.size - offset,
            "invalid OneDrive range"
        );
        let hashes = self.check_download_version(item)?;
        if len == 0 {
            if offset == 0 && item.size == 0 && hashes.any() {
                Verifier::new(&hashes).verify()?;
            }
            return Ok(());
        }
        let partial = len != item.size;
        let end = offset + len - 1;
        let path = format!("{}/content", self.item_url(&item.id));
        let response = self.http.request(Method::GET, &path, |r| {
            r.header(header::ACCEPT_ENCODING, "identity")
        })?;
        let response = if matches!(
            response.status(),
            StatusCode::FOUND | StatusCode::TEMPORARY_REDIRECT
        ) {
            let url = Zeroizing::new(
                single(response.headers(), header::LOCATION)?
                    .context("OneDrive omitted the download URL")?
                    .to_owned(),
            );
            // Release the Graph connection back to the pool before streaming content.
            drop(response);
            // Graph authorizes a single version. Only the independent storage
            // requests receive Range, and they never carry Graph credentials.
            if !partial && cloudsync_base::transfer::threads_for(item.size)>1 {
                let mut verified=VerifyingWriter::new(out,&hashes);
                if cloudsync_base::transfer::try_http_ranges(item.size, |start,stop|{
                    self.http.external_stream(Method::GET,url.as_str(),|r|{
                        r.header(header::ACCEPT_ENCODING,"identity")
                            .header(header::RANGE,format!("bytes={start}-{stop}"))
                    })
                }, |bytes|Ok(verified.write_all(bytes)?))? {
                    verified.finish()?;
                    self.check_download_version(item)?;
                    return Ok(());
                }
            }
            self.http.external_stream(Method::GET, url.as_str(), |r| {
                let r = r.header(header::ACCEPT_ENCODING, "identity");
                if partial {
                    r.header(header::RANGE, format!("bytes={offset}-{end}"))
                } else {
                    r
                }
            })?
        } else {
            response
        };
        let status = if partial {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        ensure!(
            response.status() == status,
            "unexpected OneDrive download status {}",
            response.status()
        );
        let headers = response.headers();
        let range = partial.then(|| format!("bytes {offset}-{end}/{}", item.size));
        ensure!(
            single(headers, header::CONTENT_RANGE)? == range.as_deref()
                && single(headers, header::CONTENT_ENCODING)?
                    .is_none_or(|v| v.eq_ignore_ascii_case("identity")),
            "invalid OneDrive download range or encoding"
        );
        if let Some(length) = single(headers, header::CONTENT_LENGTH)? {
            ensure!(
                length.parse::<u64>().ok() == Some(len),
                "invalid OneDrive download length"
            );
        }
        if !partial && hashes.any() {
            let mut verified = VerifyingWriter::new(out, &hashes);
            copy_exact(response, &mut verified, len)?;
            verified.finish()?;
        } else {
            copy_exact(response, out, len)?;
        }
        self.check_download_version(item)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onedrive::{http::Http, parse_item};
    use axum::{body::Body, extract::Request, http::Response, Router};
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    #[test]
    fn exact_copy_is_bounded() {
        let bytes = vec![42; 150_000];
        for size in [149_999, 150_000, 150_001] {
            let mut stage = Vec::new();
            assert_eq!(
                copy_exact(&bytes[..], &mut stage, size).is_ok(),
                size == 150_000
            );
            assert!(stage.len() as u64 <= size);
            assert_eq!(stage, bytes[..stage.len()]);
        }
    }

    #[test]
    fn redirected_download_checks_range_auth_and_final_version() {
        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let metadata = serde_json::json!({
            "id":"f", "name":"file.txt", "file":{}, "size":6, "eTag":"\"v1\"",
            "lastModifiedDateTime":"2025-01-01T00:00:00Z",
            "parentReference":{"id":"r","driveId":"d"}
        });
        let item = parse_item(metadata.clone()).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback({
            let calls = calls.clone();
            let signed = format!("{base}/signed?key=private");
            move |req: Request| {
                let mut value = metadata.clone();
                let url = signed.clone();
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    let headers = req.headers();
                    let path = req.uri().path();
                    let reply = Response::builder();
                    if path == "/signed" {
                        assert!(!headers.contains_key(header::AUTHORIZATION));
                        assert_eq!(headers[header::RANGE], "bytes=2-4");
                        assert_eq!(req.uri().query(), Some("key=private"));
                        if n == 10 {
                            // Some providers silently return 200 for ignored ranges.
                            return reply.body(Body::from("abcdef")).unwrap();
                        }
                        return reply
                            .status(206)
                            .header("content-range", "bytes 2-4/6")
                            .body(Body::from("cde"))
                            .unwrap();
                    }
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer test");
                    assert!(!headers.contains_key(header::RANGE));
                    if path.ends_with("/content") {
                        return reply
                            .status(302)
                            .header("location", url)
                            .body(Body::empty())
                            .unwrap();
                    }
                    assert_eq!(path, "/v1.0/drives/d/items/f");
                    if n == 7 {
                        value["eTag"] = serde_json::json!("\"v2\"");
                    }
                    reply.body(Body::from(value.to_string())).unwrap()
                }
            }
        });
        runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("access_token".into(), "test".into()),
                ("test_endpoint".into(), format!("{base}/v1.0")),
            ]))
            .unwrap(),
            drive_id: "d".into(),
            root_id: "r".into(),
            drive_root_id: "r".into(),
            actual_drive_type: None,
        };
        let mut stage = vec![];
        assert!(drive.download(&item, 2, u64::MAX, &mut stage).is_err());
        drive.download(&item, 2, 3, &mut stage).unwrap();
        assert_eq!(stage, b"cde");
        let err = drive.download(&item, 2, 3, &mut stage).unwrap_err();
        assert!(err.to_string().contains("changed"));
        stage.clear();
        let err = drive.download(&item, 2, 3, &mut stage).unwrap_err();
        assert!(!format!("{err:#}").contains("private"));
        assert!(stage.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 11);
    }

    #[test]
    fn temporary_redirect_works_and_chained_redirect_is_refused() {
        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let metadata = serde_json::json!({
            "id":"f", "name":"file.txt", "file":{}, "size":4, "eTag":"\"v1\"",
            "lastModifiedDateTime":"2025-01-01T00:00:00Z",
            "parentReference":{"id":"r","driveId":"d"}
        });
        let item = parse_item(metadata.clone()).unwrap();
        let mode = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback({
            let mode = mode.clone();
            let signed = format!("{base}/signed?tok=secret");
            let chain = format!("{base}/chain?tok=secret2");
            move |req: Request| {
                let value = metadata.clone();
                let signed = signed.clone();
                let chain = chain.clone();
                let cur_mode = mode.load(Ordering::SeqCst);
                async move {
                    let headers = req.headers();
                    let path = req.uri().path();
                    let reply = Response::builder();
                    if path == "/signed" {
                        assert!(!headers.contains_key(header::AUTHORIZATION));
                        if cur_mode == 1 {
                            return reply
                                .status(302)
                                .header("location", chain)
                                .body(Body::empty())
                                .unwrap();
                        }
                        return reply.status(200).body(Body::from("good")).unwrap();
                    }
                    if path == "/chain" {
                        panic!("chained redirect must never be followed");
                    }
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer test");
                    if path.ends_with("/content") {
                        return reply
                            .status(307)
                            .header("location", signed)
                            .body(Body::empty())
                            .unwrap();
                    }
                    reply.body(Body::from(value.to_string())).unwrap()
                }
            }
        });
        runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("access_token".into(), "test".into()),
                ("test_endpoint".into(), format!("{base}/v1.0")),
            ]))
            .unwrap(),
            drive_id: "d".into(),
            root_id: "r".into(),
            drive_root_id: "r".into(),
            actual_drive_type: None,
        };
        let mut out = Vec::new();
        drive.download(&item, 0, 4, &mut out).unwrap();
        assert_eq!(out, b"good");
        mode.store(1, Ordering::SeqCst);
        out.clear();
        let err = drive.download(&item, 0, 4, &mut out).unwrap_err();
        assert!(!format!("{err:#}").contains("secret"));
        assert!(out.is_empty());
    }

    #[test]
    fn full_download_verifies_native_file_hashes_and_rejects_corruption() {
        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let good = b"hello world";
        let metadata = serde_json::json!({
            "id":"h", "name":"hashed.txt",
            "file":{"hashes": crate::onedrive::hashes::compute_all(good)},
            "size": good.len(), "eTag":"\"v1\"",
            "lastModifiedDateTime":"2025-01-01T00:00:00Z",
            "parentReference":{"id":"r","driveId":"d"}
        });
        let item = parse_item(metadata.clone()).unwrap();
        let corrupt = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let app = Router::new().fallback({
            let corrupt = corrupt.clone();
            let signed = format!("{base}/cdn");
            move |req: Request| {
                let value = metadata.clone();
                let url = signed.clone();
                let corrupt = corrupt.load(Ordering::SeqCst);
                async move {
                    let path = req.uri().path();
                    let reply = Response::builder();
                    if path == "/cdn" {
                        let body: &'static [u8] =
                            if corrupt { b"hello Xorld" } else { b"hello world" };
                        return reply.status(200).body(Body::from(body)).unwrap();
                    }
                    if path.ends_with("/content") {
                        return reply
                            .status(302)
                            .header("location", url)
                            .body(Body::empty())
                            .unwrap();
                    }
                    reply.body(Body::from(value.to_string())).unwrap()
                }
            }
        });
        runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("access_token".into(), "test".into()),
                ("test_endpoint".into(), format!("{base}/v1.0")),
            ]))
            .unwrap(),
            drive_id: "d".into(),
            root_id: "r".into(),
            drive_root_id: "r".into(),
            actual_drive_type: None,
        };
        let mut stage = Vec::new();
        drive.download(&item, 0, item.size, &mut stage).unwrap();
        assert_eq!(stage, good);
        corrupt.store(true, Ordering::SeqCst);
        stage.clear();
        let err = drive.download(&item, 0, item.size, &mut stage).unwrap_err();
        assert!(err.to_string().contains("Hash verification failed"));
    }
}
