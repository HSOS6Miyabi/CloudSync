//! Graph authenticates /content and redirects to a short-lived download URL.
//! Only the second request carries Range. Never forward Graph credentials.
use super::{Drive, Item};
use anyhow::{anyhow, ensure, Context, Result};
use reqwest::{
    header::{self, HeaderMap, HeaderName},
    Method, StatusCode,
};
use std::io::{Read, Write};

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
    fn check_download_version(&self, item: &Item) -> Result<()> {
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
        Ok(())
    }

    /// Write to an unpublished stage. Discard the bytes if any check fails,
    /// including the metadata comparison after EOF.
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
        self.check_download_version(item)?;
        if len == 0 {
            return Ok(());
        }
        let partial = len != item.size;
        let end = offset + len - 1;
        let path = format!("{}/content", self.item_url(&item.id));
        let response = self.http.request(Method::GET, &path, |r| {
            r.header(header::ACCEPT_ENCODING, "identity")
        })?;
        let response = if response.status() == StatusCode::FOUND {
            let url = single(response.headers(), header::LOCATION)?
                .context("OneDrive omitted the download URL")?;
            self.http.external(Method::GET, url, |r| {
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
        copy_exact(response, out, len)?;
        self.check_download_version(item)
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
        crate::remote_store::initialize_tls();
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
}
