//! Whole-file streaming PUT for the ordinary authorized WebDAV staging path.
//! OpenDAL WebDAV uses a OneShotWriter, so repeatedly calling write() is not
//! a supported large-file upload. Never publish directly to the target here.
use super::{checked_relative, Auth, EmptyCollection};
use anyhow::{ensure, Context, Result};
use futures_util::StreamExt;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;

#[derive(Default)]
struct TransferWitness {
    bytes: u64,
    hash: blake3::Hasher,
}

impl EmptyCollection {
    pub(in crate::remote_store) async fn stage_large_put(
        &self,
        stage: &str,
        file: std::fs::File,
        size: u64,
    ) -> Result<String> {
        checked_relative(stage)?;
        let leaf = stage.rsplit('/').next().context("missing staging name")?;
        let suffix = leaf
            .strip_prefix(".cloudsync-upload-")
            .context("not an owned staging name")?;
        ensure!(
            suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid staging identity"
        );
        let before = file.metadata()?;
        let source_check = file;
        let file = crate::remote_store::payload_read(&source_check)?;
        ensure!(
            before.is_file() && before.len() == size && size > 0,
            "invalid staged PUT source length"
        );
        let mut url = self.base.clone();
        {
            let mut parts = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid WebDAV staging root"))?;
            parts.pop_if_empty();
            for part in stage.split('/') {
                parts.push(part);
            }
        }
        let witness = Arc::new(Mutex::new(TransferWitness::default()));
        let observe = witness.clone();
        // ReaderStream provides bounded buffers; the Body is not cloneable
        // or collected into memory. Never send more than declared length.
        let body = ReaderStream::with_capacity(file.take(size), 64 * 1024).map(move |item| {
            let bytes = item?;
            let mut w = observe
                .lock()
                .map_err(|_| std::io::Error::other("WebDAV staging witness unavailable"))?;
            w.bytes = w
                .bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| std::io::Error::other("WebDAV staged length overflow"))?;
            if w.bytes > size {
                return Err(std::io::Error::other(
                    "WebDAV staged length exceeds declaration",
                ));
            }
            w.hash.update(&bytes);
            Ok::<_, std::io::Error>(bytes)
        });
        let request = self
            .plan
            .staged_put_request(url.clone())
            .await?
            .header(reqwest013::header::CONTENT_LENGTH, size)
            .header(reqwest013::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest013::header::IF_NONE_MATCH, "*")
            .body(reqwest013::Body::wrap_stream(body));
        let request = match &self.auth {
            Auth::None => request,
            Auth::Basic(user, password) => request.basic_auth(user, Some(password)),
            Auth::Bearer(token) => request.bearer_auth(token),
        };
        // Error/status is always terminal for this attempt. Leave a possible
        // staging object for inspection; no retry, target MOVE, or stage DELETE.
        let mut reply = request.send().await.map_err(|_| {
            anyhow::anyhow!("WebDAV staged PUT outcome unconfirmed; preserve source and stage")
        })?;
        self.plan.observe(reply.version());
        ensure!(
            reply.url() == &url
                && self.plan.staged_put_response_version_ok(reply.version())
                && matches!(reply.status().as_u16(), 200 | 201 | 204),
            "WebDAV staged PUT refused or outcome unconfirmed; preserve source and stage"
        );
        // In reqwest H3, request-frame transmission runs in a background
        // task; its late errors can surface while consuming the response.
        // Never advance on headers alone, nor collect arbitrary response data.
        let mut response_bytes = 0usize;
        while let Some(chunk) = reply
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("WebDAV staged PUT response incomplete; preserve stage"))?
        {
            response_bytes = response_bytes
                .checked_add(chunk.len())
                .context("WebDAV staged PUT response size overflow")?;
            ensure!(
                response_bytes <= 64 * 1024,
                "WebDAV staged PUT response exceeds bound; preserve stage"
            );
        }
        let after = source_check.metadata()?;
        ensure!(
            after.len() == before.len() && after.modified()? == before.modified()?,
            "WebDAV staged PUT source changed; preserve source and stage"
        );
        let w = witness
            .lock()
            .map_err(|_| anyhow::anyhow!("WebDAV staging witness unavailable"))?;
        ensure!(
            w.bytes == size,
            "WebDAV staged PUT did not consume complete source; preserve stage"
        );
        Ok(w.hash.finalize().to_hex().to_string())
    }
}
