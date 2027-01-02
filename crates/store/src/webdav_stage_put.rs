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
        let before = file.metadata()?;
        let source_check = file;
        let file = crate::remote_store::payload_read(&source_check)?;
        ensure!(
            before.is_file() && before.len() == size && size > 0,
            "invalid staged PUT source length"
        );
        let stream=ReaderStream::with_capacity(file.take(size),64*1024);
        let digest=self.stage_put_stream(stage,stream,size).await?;
        let after = source_check.metadata()?;
        ensure!(
            after.len() == before.len() && after.modified()? == before.modified()?,
            "WebDAV staged PUT source changed; preserve source and stage"
        );
        Ok(digest)
    }

    pub(in crate::remote_store) async fn stage_parts_put(&self,stage:&str,parts:&[bytes::Bytes],size:u64)->Result<String>{
        let stream=futures_util::stream::iter(parts.to_vec().into_iter().map(Ok::<_,std::io::Error>));
        self.stage_put_stream(stage,stream,size).await
    }

    pub(in crate::remote_store) async fn stage_async_stream_put(
        &self,
        stage: &str,
        stream: impl futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static,
        size: u64,
    ) -> Result<String> {
        self.stage_put_stream(stage, stream, size).await
    }

    pub(in crate::remote_store) async fn stage_wire_put(&self,stage:&str,reader:Box<dyn std::io::Read+Send>,size:u64)->Result<String>{
        let stream=futures_util::stream::try_unfold((reader,size),|(mut reader,remaining)|async move{
            if remaining==0{
                let mut probe=[0u8;1];
                if reader.read(&mut probe)?!=0{return Err(std::io::Error::other("prepared wire exceeds length"))}
                return Ok(None)
            }
            let count=remaining.min(128*1024) as usize;
            let mut chunk=vec![0u8;count];reader.read_exact(&mut chunk)?;
            // HTTP may stop polling at Content-Length. Verify EOF on
            // the actual last chunk before allowing it to leave.
            if remaining==count as u64{
                let mut probe=[0u8;1];
                if reader.read(&mut probe)?!=0{return Err(std::io::Error::other("prepared wire exceeds length"))}
            }
            Ok::<_,std::io::Error>(Some((bytes::Bytes::from(chunk),(reader,remaining-count as u64))))
        });
        self.stage_put_stream(stage,stream,size).await
    }

    pub(in crate::remote_store) async fn stage_put_stream(&self,stage:&str,stream:impl futures_util::Stream<Item=std::io::Result<bytes::Bytes>> + Send + 'static,
        size:u64)->Result<String>{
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
        // or collected into memory. Never send more than declared length, and
        // emit an explicit stream error on premature EOF so HTTP/1.1 never
        // stalls waiting for remaining Content-Length bytes.
        let body = futures_util::stream::unfold((Box::pin(stream), observe, false), move |(mut inner, observe, done)| async move {
            if done {
                return None;
            }
            match inner.next().await {
                Some(Ok(bytes)) => {
                    let check = (|| -> std::io::Result<bytes::Bytes> {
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
                        Ok(bytes)
                    })();
                    let failed = check.is_err();
                    Some((check, (inner, observe, failed)))
                }
                Some(Err(e)) => Some((Err(e), (inner, observe, true))),
                None => {
                    let actual = observe.lock().map(|w| w.bytes).unwrap_or(0);
                    if actual < size {
                        Some((
                            Err(std::io::Error::other(
                                "WebDAV staged PUT stream truncated before Content-Length",
                            )),
                            (inner, observe, true),
                        ))
                    } else {
                        None
                    }
                }
            }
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
