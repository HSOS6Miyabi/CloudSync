//! Bounded handoff between HTTP body readers and storage writers. EOF alone
//! never authorizes publication: the producer must explicitly commit.
use super::{backend::*, native::Native, DownloadMode};
use cloudsync_store::remote_store::{local_path, Stat, Store};
use anyhow::{ensure, Context, Result};
use base64::Engine;
use protocol_digest::{Digest, Md5};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{oneshot, Semaphore},
};
use tokio_util::io::ReaderStream;

const BLOCK: usize = 256 * 1024;
pub struct Transfers {
    pub native: Option<Native>,
    pub upload_mode: super::UploadMode,
    pub mode: DownloadMode,
    pub ttl: Duration,
    pub slots: Arc<Semaphore>,
    pub writer: Arc<tokio::sync::Mutex<()>>,
    pub buffers: Arc<Semaphore>,
    pub parts: super::parts::Journal,
    #[cfg(windows)]
    pub raw_ingress: Option<Arc<cloudsync_engine::local_ingress_journal::RawJournal>>,
    pub mpu_authority: Option<Arc<std::sync::Mutex<cloudsync_workspace_state::multipart_authority::MpuAuthorityJournal>>>,
    pub webdav_ingress: Option<Arc<super::webdav_ingress_journal::WebdavMoveJournal>>,
    pub preprocess: Arc<super::preprocess::Preprocessor>,
}
// The request can stay open for hours. Check its original conditions again
// while holding the same publication lock as the final rename or commit.
#[derive(Clone)]
pub enum Publication {
    Replace,
    Create,
    Conditional(Arc<dyn Fn(Option<&Stat>) -> bool + Send + Sync>),
}

#[derive(Debug)]
pub struct DestinationChanged;

impl std::fmt::Display for DestinationChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("destination changed")
    }
}
impl std::error::Error for DestinationChanged {}

impl Publication {
    pub fn check(&self, store: &Store, path: &str) -> Result<()> {
        let allowed = match self {
            Self::Replace => true,
            Self::Create => stat(store, path)?.is_none(),
            Self::Conditional(accept) => accept(stat(store, path)?.as_ref()),
        };
        ensure!(allowed, DestinationChanged);
        Ok(())
    }
    pub fn check_with_preprocess(
        &self,
        store: &Store,
        path: &str,
        pp: &super::preprocess::Preprocessor,
    ) -> Result<()> {
        if !pp.active() {
            return self.check(store, path);
        }
        let allowed = match self {
            Self::Replace => true,
            Self::Create => pp.stat_logical(store, path)?.is_none(),
            Self::Conditional(accept) => accept(pp.stat_logical(store, path)?.as_ref()),
        };
        ensure!(allowed, DestinationChanged);
        Ok(())
    }
    pub fn new_only(&self) -> bool {
        matches!(self, Self::Create)
    }
}

enum PipeHash {
    None,
    Blake3(blake3::Hasher),
    Md5(Md5),
}
impl PipeHash {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::None => {},
            Self::Blake3(h) => { h.update(bytes); },
            Self::Md5(h) => h.update(bytes),
        }
    }
    // A requested Content-MD5 must actually be computed on the incoming
    // stream. Ordinary non-S3 callers neither request nor compute a digest.
    fn finish(self, expected_md5: Option<&str>) -> (bool, Option<String>) {
        match self {
            Self::None => (expected_md5.is_none(), None),
            Self::Blake3(h) => (expected_md5.is_none(), Some(h.finalize().to_hex().to_string())),
            Self::Md5(h) => {
                let digest=h.finalize();
                (expected_md5.is_none_or(|m| m==base64::engine::general_purpose::STANDARD.encode(digest)),
                 Some(::hex::encode(digest)))
            }
        }
    }
}
pub struct Pipe {
    tx: DuplexStream,
    done: oneshot::Sender<()>,
    worker: tokio::task::JoinHandle<Result<Stat>>,
    len: u64,
    expected: Option<u64>,
    hash: PipeHash,
}
impl Pipe {
    pub fn start(db: Backend, path: String, expected: Option<u64>, rule: Publication) -> Self {
        let (tx, rx) = tokio::io::duplex(BLOCK);
        let (done, commit) = oneshot::channel();
        let worker = tokio::spawn(write(db, path, rx, commit, expected, rule));
        Self {
            tx,
            done,
            worker,
            len: 0,
            expected,
            hash: PipeHash::None,
        }
    }
    pub fn with_s3_checksum(mut self, content_md5: bool) -> Self {
        self.hash = if content_md5 { PipeHash::Md5(Md5::new()) } else { PipeHash::Blake3(blake3::Hasher::new()) };
        self
    }
    pub async fn push(&mut self, b: &[u8]) -> Result<()> {
        self.len = self
            .len
            .checked_add(b.len() as u64)
            .context("length overflow")?;
        ensure!(
            self.expected.is_none_or(|v| self.len <= v),
            "excess upload data"
        );
        self.hash.update(b);
        self.tx.write_all(b).await?;
        Ok(())
    }
    pub async fn finish(self, md5: Option<&str>) -> Result<(Stat, Option<String>)> {
        let (integrity, digest) = self.hash.finish(md5);
        let valid = self.expected.is_none_or(|v| v == self.len) && integrity;
        drop(self.tx);
        if valid {
            let _ = self.done.send(());
        } else {
            drop(self.done)
        }
        let result = self.worker.await?;
        let stat = result?;
        ensure!(valid, "upload integrity check failed");
        ensure!(stat.size == self.len, "published length differs");
        Ok((stat, digest))
    }
}

// A disconnected HTTP handler can drop the result of acquisition before
// polling it, or drop it during commit. Keep the writer until the remote
// release finishes and run provider I/O only inside a dispatch visitor.
struct PublicationLease {
    remote: Option<cloudsync_store::remote_store::StorageLock>,
    writer: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl PublicationLease {
    fn release(&mut self) -> Option<tokio::task::JoinHandle<Result<()>>> {
        let lock = self.remote.take()?;
        let writer = self.writer.take();
        Some(cloudsync_base::transfer::dispatch::spawn(move || {
            let _writer = writer;
            lock.release()
        }))
    }
}

impl Drop for PublicationLease {
    fn drop(&mut self) {
        if self.remote.is_some() {
            let lock = self.remote.take();
            let writer = self.writer.take();
            // StorageLock::drop reports a failed release on this path.
            cloudsync_base::transfer::dispatch::spawn(move || {
                let _writer = writer;
                drop(lock);
            });
        }
    }
}

impl Backend {
    pub async fn location(&self, p: &str) -> Result<Option<String>> {
        if self.3.mode == DownloadMode::Proxy
            || temporary(p)
            || self.3.preprocess.is_transformed_path(p)
        {
            return Ok(None);
        }
        let url = match self.0.as_ref() {
            Store::Remote {
                op,
                multipart: Some(_),
                ..
            } => {
                let req = op
                    .presign_read_with(p, self.3.ttl)
                    .override_content_disposition("attachment")
                    .await?;
                // A browser must be able to use the URL alone. Never expose SSE-C headers.
                ensure!(
                    req.header().keys().all(|k| k == "host"),
                    "presign needs private headers"
                );
                let url = reqwest013::Url::parse(&req.uri().to_string())?;
                ensure!(
                    url.username().is_empty()
                        && url.password().is_none()
                        && url
                            .query_pairs()
                            .any(|(k, _)| k.eq_ignore_ascii_case("X-Amz-Signature")),
                    "not a signed URL"
                );
                Some(url.to_string())
            }
            Store::Remote {
                webdav_empty: Some(dav),
                ..
            } => match dav.download_location(p).await? {
                Some(raw) => {
                    let url = reqwest013::Url::parse(&raw)?;
                    ensure!(
                        matches!(url.scheme(), "http" | "https")
                            && url.username().is_empty()
                            && url.password().is_none()
                            && !url.as_str().chars().any(char::is_control),
                        "invalid WebDAV redirect URL"
                    );
                    Some(url.to_string())
                }
                None => None,
            },
            _ => None,
        };
        Ok(url)
    }
    pub async fn verify_target(&self, p: String, new: bool) -> Result<bool> {
        let pp = self.3.preprocess.clone();
        self.call(move |s| {
            let prev = if pp.active() {
                pp.stat_logical(s, &p)?
            } else {
                stat(s, &p)?
            };
            ensure!(
                prev.as_ref().is_none_or(|v| v.file) && (!new || prev.is_none()),
                "destination conflict"
            );
            if !pp.active() {
                if let Some((parent, _)) = p.rsplit_once('/') {
                    s.mkdir(parent)?
                }
            }
            Ok(prev.is_none())
        })
        .await
    }
    pub async fn remote_commit<T>(
        &self,
        p: String,
        rule: Publication,
        op: impl std::future::Future<Output = Result<T>>,
    ) -> Result<(T, Stat)> {
        let writer = self.3.writer.clone().lock_owned().await;
        let target = p.clone();
        let direct = self.2;
        let pp = self.3.preprocess.clone();
        let mut lease = self
            .call(move |s| {
                let guard = direct
                    .then(|| s.lock(".cloudsync-direct/write.lock"))
                    .transpose()?;
                ensure!(pp.raw_upload_route(s,&target)?,DestinationChanged);
                rule.check_with_preprocess(s, &target, &pp)?;
                Ok(PublicationLease { remote: guard, writer: Some(writer) })
            })
            .await?;
        let pp_after = self.3.preprocess.clone();
        let result = async {
            let value = op.await?;
            let rev = self
                .call(move |s| {
                    if pp_after.active() {
                        pp_after.stat_logical(s, &p)?.context("missing published file")
                    } else {
                        s.stat(&p)?.context("missing published file")
                    }
                })
                .await?;
            Ok((value, rev))
        }.await;
        if let Some(release) = lease.release() {
            let released = release.await;
            if result.is_ok() {
                released??;
            }
        }
        result
    }
}
async fn write(
    db: Backend,
    p: String,
    mut rx: DuplexStream,
    commit: oneshot::Receiver<()>,
    len: Option<u64>,
    rule: Publication,
) -> Result<Stat> {
    let new = rule.new_only();
    let _fresh=db.verify_target(p.clone(), new).await?;
    let pp_preflight=db.3.preprocess.clone();
    let raw_target=p.clone();
    let raw_route=db.call(move|store|{
        let raw=pp_preflight.raw_upload_route(store,&raw_target)?;
        if raw{if let Some((parent,_))=raw_target.rsplit_once('/'){store.mkdir(parent)?;}}
        Ok(raw)
    }).await?;
    #[cfg(windows)]
    if !raw_route && _fresh && matches!(db.0.as_ref(),Store::Local(_)) {
        let pp=db.3.preprocess.clone();let logical=p.clone();let admitted=rule.clone();
        let mapped=db.call(move|s|{
            admitted.check_with_preprocess(s,&logical,&pp)?;
            pp.local_fresh_name_mapped_ingress_target(s,&logical)
        }).await?;
        if let Some(target)=mapped{
            return write_fresh_local_raw(db,p,target,rx,commit,len,rule,true).await;
        }
        // A fresh ordinary PUT may use the same no-clobber transaction as an
        // explicit create. Recheck the actual request conditions before any
        // staging and again at commit; a concurrent destination is never
        // replaced merely because the original PUT allowed replacement.
        let pp=db.3.preprocess.clone();let logical=p.clone();let admitted=rule.clone();
        let recipe=db.call(move|s|{
            admitted.check_with_preprocess(s,&logical,&pp)?;
            if let Some(target)=pp.local_fresh_crypt_ingress_target(s,&logical)?{
                return Ok(Some((target,true,None)));
            }
            let strategy=Some(pp.one_shot_compression());
            if let Some(target)=pp.local_fresh_compressed_crypt_ingress_target(s,&logical)?{
                return Ok(Some((target,true,strategy)));
            }
            Ok(pp.local_fresh_large_compression_ingress_target(s,&logical,len)?.map(|target|(target,false,strategy)))
        }).await?;
        if let Some((target,encrypted,strategy))=recipe{
            if let Some(mode)=strategy{
                ensure!(mode.supports_one_shot(),"exact-adaptive compression requires independently replayable input; one-shot upload held");
                ensure!(len.is_some(),"strict one-shot compression requires exact Content-Length");
            }
            return write_fresh_local_encoded(db,p,target,rx,commit,len,rule,encrypted,strategy).await;
        }
    }
    if !raw_route && new && db.0.is_s3() {
        let pp = db.3.preprocess.clone();
        let logical = p.clone();
        let plan = db
            .call(move |s| pp.s3_fresh_single_pass_plan(s, &logical, len))
            .await?;
        if let Some(plan) = plan {
            let native = db
                .3
                .native
                .as_ref()
                .context("single-pass S3 preprocessed upload requires qualified Native S3 transport (HOLD)")?;
            ensure!(
                db.3.mpu_authority.is_some()
                    && native.qualify_conditional_multipart(&db.1).await,
                "S3 endpoint did not pass live Native conditional MPU qualification (HOLD; refusing full-file spool fallback)"
            );
            return write_s3_single_pass_mpu(db, p, Some(plan), rx, commit, len, rule).await;
        }
    }
    if !raw_route && new {
        if let Some(plain_len) = len {
            let caps = db.0.upload_capabilities();
            if db.0.direct_webdav_supported() && caps.can_stream_one_shot_crypt(Some(plain_len)).is_ok() {
                let pp = db.3.preprocess.clone();
                let logical = p.clone();
                let target = db.call(move |s| pp.webdav_fresh_crypt_ingress_target(s, &logical)).await?;
                if let Some(target) = target {
                    return write_fresh_webdav_crypt(db, p, target, rx, commit, plain_len, rule).await;
                }
            }
        }
    }
    // No complete logical body temporary file or transform-to-temp fallback.
    // The unqualified routes must preserve the old generation and fail
    // before consuming the body, regardless of explicit compression setting.
    ensure!(raw_route,"transformed one-shot ingress has no qualified single-stage route; original destination preserved");
    let store = db.0.as_ref().clone();
    let name = format!(".cloudsync-upload-{}", uuid::Uuid::new_v4().simple());
    let tmp = p
        .rsplit_once('/')
        .map_or_else(|| name.clone(), |(dir, _)| format!("{dir}/{name}"));
    match store {
        Store::Local(root) => {
            #[cfg(windows)]
            if new {
                let target=p.clone();
                return write_fresh_local_raw(db,p,target,rx,commit,len,rule,false).await;
            }
            let target = local_path(&root, &p)?;
            let (file, path) = tempfile::Builder::new()
                .prefix(".cloudsync-serve-")
                .tempfile_in(target.parent().context("missing parent")?)?
                .into_parts();
            let mut file = cloudsync_transfer_io::file::StageWriter::new(file)?;
            let mut buf = vec![0u8; BLOCK];
            loop {
                let n = rx.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n]).await?;
            }
            commit.await?;
            file.finish()?;
            let pp=db.3.preprocess.clone();
            return db
                .write(move |s| {
                    let target = local_path(&root, &p)?;
                    ensure!(pp.raw_upload_route(s,&p)?,DestinationChanged);
                    rule.check_with_preprocess(s,&p,&pp)?;
                    if new {
                        path.persist_noclobber(&target)?
                    } else {
                        path.persist(&target)?
                    }
                    cloudsync_base::model::sync_dir(target.parent().unwrap())?;
                    s.stat(&p)?.context("published file missing")
                })
                .await;
        }
        Store::Remote {
            multipart: Some(_),
            op,
            ..
        } => {
            if new
                && db.3.native.is_some()
                && db.3.mpu_authority.is_some()
                && db
                    .3
                    .native
                    .as_ref()
                    .unwrap()
                    .qualify_conditional_multipart(&db.1)
                    .await
            {
                return write_s3_single_pass_mpu(db, p, None, rx, commit, len, rule).await;
            }
            if let (Some(native), Some(size)) = (&db.3.native, len.filter(|n| *n > 0)) {
                let id = native.begin(&p).await?;
                if let Err(e) = db.3.parts.pending(&p, &id, true) {
                    let _ = native.abort(&p, &id).await;
                    return Err(e);
                }
                let result = async {
                    let mut parts = vec![];
                    let mut left = size;
                    let step = size.div_ceil(10000).max(16 << 20);
                    ensure!(step <= 5u64 << 30, "object too large");
                    while left > 0 {
                        let n = step.min(left);
                        let number = parts.len() as i32 + 1;
                        let (body, recover) = limited_body(rx, n);
                        let tag = native.part(&p, &id, number, Some(n), None, body).await?;
                        rx = recover.await?;
                        left -= n;
                        parts.push((number, tag));
                    }
                    commit.await?;
                    let (_, rev) = db.remote_commit(p.clone(), rule, native.complete(&p, &id, &parts, new))
                        .await?;
                    Ok::<_, anyhow::Error>(rev)
                }
                .await;
                if result.is_ok() || native.abort(&p, &id).await.is_ok() {
                    db.3.parts.pending(&p, &id, false)?;
                }
                result
            } else {
                // OpenDAL retains role discovery, SSE and checksum policy for managed credentials.
                let chunk = len.unwrap_or(0).div_ceil(10000).max(8 << 20);
                let mib = u32::try_from(
                    chunk
                        .div_ceil(1 << 20)
                        .checked_mul(2)
                        .context("upload buffer budget overflow")?,
                )?;
                ensure!(
                    mib <= db.3.parts.memory,
                    "configured upload buffer budget too small"
                );
                let _permit = db.3.buffers.clone().acquire_many_owned(mib).await?;
                let mut writer = op
                    .writer_with(&p)
                    .chunk(chunk as usize)
                    .concurrent(1)
                    .if_not_exists(new)
                    .await?;
                let result = async {
                    let mut buf = vec![0u8; BLOCK];
                    loop {
                        let n = rx.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        writer
                            .write(bytes::Bytes::copy_from_slice(&buf[..n]))
                            .await?;
                    }
                    commit.await?;
                    db.remote_commit(p.clone(), rule, async {
                        writer.close().await?;
                        Ok(())
                    })
                    .await
                }
                .await;
                if result.is_err() {
                    let _ = writer.abort().await;
                }
                result.map(|(_, rev)| rev)
            }
        }
        other => {
            let result = async {
                match other {
                    Store::Remote {
                        webdav_empty: Some(ref dav),
                        ..
                    } => {
                        let body =
                            reqwest013::Body::wrap_stream(ReaderStream::with_capacity(rx, BLOCK));
                        dav.stream_put(&tmp, body, len).await?;
                    }
                    _ => {
                        let dst = tmp.clone();
                        let s = other.clone();
                        let input = cloudsync_base::transfer::dispatch::Input(rx);
                        cloudsync_base::transfer::dispatch::spawn(move || s.serve_write_stream(&dst, input))
                            .await??;
                    }
                }
                commit.await?;
                let from = tmp.clone();
                let dest = p.clone();
                let pp=db.3.preprocess.clone();
                db.write(move |s| {
                    ensure!(pp.raw_upload_route(s,&dest)?,DestinationChanged);
                    rule.check_with_preprocess(s,&dest,&pp)?;
                    ensure!(s.serve_native_move(&from, &dest)?, "no safe move");
                    s.stat(&dest)?.context("missing published file")
                })
                .await
            }
            .await;
            if result.is_err() {
                let _ = db.call(move |s| s.delete_file(&tmp)).await;
            }
            result
        }
    }
}

/// Counted synchronous reader over a one-shot HTTP body; detects excess or
/// truncated payloads without computing a redundant logical digest.
struct CountedSyncInput<R> {
    reader: R,
    expected: Option<u64>,
    received: u64,
}
impl<R: std::io::Read> std::io::Read for CountedSyncInput<R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(b)?;
        self.received = self
            .received
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("upload extent overflow"))?;
        if self.expected.is_some_and(|v| self.received > v) {
            return Err(std::io::Error::other("excess upload data"));
        }
        Ok(n)
    }
}

/// Bounded in-memory wire part accumulator: hashes the exact wire byte stream
/// once with BLAKE3 and emits fixed-size 8–16 MiB `Bytes` parts over a bounded
/// channel (capacity 1) with zero temp files.
struct BoundedWirePartSink {
    part_size: usize,
    buf: Vec<u8>,
    hasher: blake3::Hasher,
    total_wire: u64,
    tx: tokio::sync::mpsc::Sender<bytes::Bytes>,
}
impl BoundedWirePartSink {
    fn new(part_size: usize, tx: tokio::sync::mpsc::Sender<bytes::Bytes>) -> Self {
        Self {
            part_size,
            buf: Vec::with_capacity(part_size),
            hasher: blake3::Hasher::new(),
            total_wire: 0,
            tx,
        }
    }
    fn flush_part(&mut self) -> std::io::Result<()> {
        let part = std::mem::replace(&mut self.buf, Vec::with_capacity(self.part_size));
        cloudsync_transfer_io::wait(self.tx.send(bytes::Bytes::from(part)))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "S3 part uploader closed"))
    }
    fn finish(mut self) -> std::io::Result<(u64, String)> {
        if !self.buf.is_empty() || self.total_wire == 0 {
            let last = std::mem::take(&mut self.buf);
            cloudsync_transfer_io::wait(self.tx.send(bytes::Bytes::from(last)))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "S3 part uploader closed"))?;
        }
        drop(self.tx);
        Ok((self.total_wire, self.hasher.finalize().to_hex().to_string()))
    }
}
impl std::io::Write for BoundedWirePartSink {
    fn write(&mut self, mut src: &[u8]) -> std::io::Result<usize> {
        let written = src.len();
        self.hasher.update(src);
        self.total_wire = self
            .total_wire
            .checked_add(written as u64)
            .ok_or_else(|| std::io::Error::other("wire size overflow"))?;
        while !src.is_empty() {
            let room = self.part_size - self.buf.len();
            let take = room.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() == self.part_size {
                self.flush_part()?;
            }
        }
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Synchronous `std::io::Write` adapter over a bounded `tokio::io::DuplexStream`
/// running inside `cloudsync_base::transfer::dispatch::spawn` (zero OS threads).
struct DispatchOutput<W>(W);
impl<W: tokio::io::AsyncWrite + Unpin> std::io::Write for DispatchOutput<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        cloudsync_transfer_io::wait(self.0.write(buf))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        cloudsync_transfer_io::wait(self.0.flush())
    }
}

/// Qualified Native S3 single-pass bounded multipart upload governed by
/// shared `state.db` (`MpuAuthorityJournal`). Zero full-file logical,
/// compressed, or wire temp spools; bounded 8–16 MiB parts; single wire
/// BLAKE3; durable CAS Arm -> conditional CompleteMultipartUpload ->
/// positive strong-ETag bounded readback verification.
async fn write_s3_single_pass_mpu(
    db: Backend,
    logical_path: String,
    plan: Option<super::preprocess::S3SinglePassPlan>,
    rx: DuplexStream,
    commit: oneshot::Receiver<()>,
    len: Option<u64>,
    rule: Publication,
) -> Result<Stat> {
    use cloudsync_workspace_state::multipart_authority::{MpuReservation, S3_MAX_PARTS};
    use super::native::CompleteOutcome;
    use std::io::Read as _;
    use wps365_sdk::transform::{self, CompressModeV2, CsCompHeader};

    ensure!(rule.new_only(), "qualified single-pass S3 MPU requires create-only rule");
    let native = db.3.native.as_ref().context("Native S3 transport unavailable")?;
    let auth_arc = db
        .3
        .mpu_authority
        .clone()
        .context("shared state.db MPU authority unavailable")?;

    let target = plan
        .as_ref()
        .map_or_else(|| logical_path.clone(), |pl| pl.target.clone());
    let recipe_digest = plan.as_ref().map_or_else(
        || {
            blake3::hash(format!("serve-s3-raw-v1|{target}").as_bytes())
                .to_hex()
                .to_string()
        },
        |pl| pl.recipe_digest.clone(),
    );
    let op = cloudsync_base::model::new_id();
    let owner_id = format!("serve:{}", db.1);

    // Part size: bounded 8–16 MiB (scaled only if known_len > 80 GiB to stay <= 10,000 parts).
    const MIN_PART: u64 = 8 << 20;
    let estimated_wire = match (len, &plan) {
        (Some(n), Some(pl)) if pl.encrypt => wps365_sdk::transform::RcloneCrypt::encrypted_size(n),
        (Some(n), _) => n,
        (None, _) => 0,
    };
    let part_size = usize::try_from(
        estimated_wire
            .div_ceil(S3_MAX_PARTS as u64)
            .max(MIN_PART),
    )
    .context("S3 part size overflow")?;
    ensure!(part_size as u64 <= 5u64 << 30, "object exceeds S3 multipart limit");

    // 1. Reserve in shared state.db BEFORE dispatching CreateMultipartUpload.
    {
        let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
        auth.reserve(&MpuReservation {
            op: op.clone(),
            owner_id,
            recipe_digest,
            target: target.clone(),
            create_only: true,
            prior_etag: None,
        })?;
    }

    // 2. CreateMultipartUpload; ambiguous failure -> Unknown (HOLD), never assumed absent!
    let upload_id = match native.begin(&target).await {
        Ok(uid) => {
            let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
            auth.bind_upload_id(&op, &uid)?;
            uid
        }
        Err(e) => {
            let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
            let _ = auth.record_unknown(&op, &format!("CreateMultipartUpload ambiguous: {e:#}"));
            return Err(e);
        }
    };

    // Helper closure for precise pre-arm abort (ONLY valid in Bound/Sealed).
    let abort_pre_arm = |reason: String| {
        let auth_arc = auth_arc.clone();
        let op = op.clone();
        async move {
            let authorized = {
                let auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                auth.authorize_precise_abort(&op)
            };
            if let Ok((abort_target, abort_uid)) = authorized {
                if native.abort(&abort_target, &abort_uid).await.is_ok() {
                    let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = auth.record_aborted(&op, &reason);
                }
            }
        }
    };

    // 3. Single-pass bounded transform + wire BLAKE3 + 8–16 MiB part uploads.
    let (part_tx, mut part_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(1);
    let pp = db.3.preprocess.clone();
    let plan_for_enc = plan.clone();
    let enc_handle = cloudsync_base::transfer::dispatch::spawn(move || -> Result<(u64, u64, String)> {
        let mut input = CountedSyncInput {
            reader: cloudsync_base::transfer::dispatch::Input(rx),
            expected: len,
            received: 0,
        };
        let mut sink = BoundedWirePartSink::new(part_size, part_tx);
        match plan_for_enc {
            None => {
                std::io::copy(&mut input, &mut sink)?;
            }
            Some(pl) if pl.compress == CompressModeV2::Off && pl.encrypt => {
                let crypt = pp.require_crypt_clone()?;
                crypt.encrypt(&mut input, &mut sink)?;
            }
            Some(pl) => {
                let known = len.context("compressed S3 single-pass requires known Content-Length")?;
                // Bounded 64 KiB entropy probe in memory (zero temp file).
                let mut prefix = Vec::with_capacity(64 * 1024);
                input
                    .by_ref()
                    .take(64 * 1024)
                    .read_to_end(&mut prefix)?;
                let should_compress = known > 0
                    && transform::should_attempt_compression_for_bytes(Some(&pl.leaf), &prefix);
                let mut chained = std::io::Read::chain(std::io::Cursor::new(prefix), &mut input);
                if !should_compress {
                    if pl.encrypt {
                        let crypt = pp.require_crypt_clone()?;
                        crypt.encrypt(&mut chained, &mut sink)?;
                    } else {
                        std::io::copy(&mut chained, &mut sink)?;
                    }
                } else if !pl.encrypt {
                    let hdr = CsCompHeader {
                        codec: pl.compress,
                        original_len: known,
                    }
                    .encode();
                    std::io::Write::write_all(&mut sink, &hdr)?;
                    match pl.compress {
                        CompressModeV2::Zstd => {
                            transform::zstd_compress(&mut chained, &mut sink, pl.compress_level)?;
                        }
                        CompressModeV2::Gzip => {
                            transform::gzip_compress(&mut chained, &mut sink, pl.compress_level)?;
                        }
                        CompressModeV2::Off => unreachable!(),
                    }
                } else {
                    // Single-pass compress -> bounded 256 KiB duplex -> RcloneCrypt -> BoundedWirePartSink.
                    // Runs on the shared dispatch coroutine pool with zero OS thread spawns.
                    let crypt = pp.require_crypt_clone()?;
                    let (duplex_tx, duplex_rx) = tokio::io::duplex(256 * 1024);
                    let hdr = CsCompHeader {
                        codec: pl.compress,
                        original_len: known,
                    }
                    .encode();
                    let codec = pl.compress;
                    let level = pl.compress_level;
                    let enc_task = cloudsync_base::transfer::dispatch::spawn(move || -> Result<(u64, String)> {
                        let mut pipe_reader = cloudsync_base::transfer::dispatch::Input(duplex_rx);
                        crypt.encrypt(&mut pipe_reader, &mut sink)?;
                        Ok(sink.finish()?)
                    });
                    let mut pw = DispatchOutput(duplex_tx);
                    let comp_res = (|| -> Result<()> {
                        std::io::Write::write_all(&mut pw, &hdr)?;
                        match codec {
                            CompressModeV2::Zstd => {
                                transform::zstd_compress(&mut chained, &mut pw, level)?;
                            }
                            CompressModeV2::Gzip => {
                                transform::gzip_compress(&mut chained, &mut pw, level)?;
                            }
                            CompressModeV2::Off => unreachable!(),
                        }
                        std::io::Write::flush(&mut pw)?;
                        Ok(())
                    })();
                    drop(pw);
                    let enc_out = cloudsync_transfer_io::wait(enc_task)
                        .context("S3 crypt coroutine join failed")?;
                    comp_res?;
                    let (wire_len, wire_b3) = enc_out?;
                    ensure!(
                        len.is_none_or(|expected| input.received == expected),
                        "incomplete upload"
                    );
                    return Ok((input.received, wire_len, wire_b3));
                }
            }
        }
        ensure!(
            len.is_none_or(|expected| input.received == expected),
            "incomplete upload"
        );
        let logical_len = input.received;
        let (wire_len, wire_b3) = sink.finish()?;
        Ok((logical_len, wire_len, wire_b3))
    });

    let mut part_num: i32 = 0;
    let mut upload_err: Option<anyhow::Error> = None;
    while let Some(part_bytes) = part_rx.recv().await {
        part_num += 1;
        if part_num > S3_MAX_PARTS {
            upload_err = Some(anyhow::anyhow!("S3 upload exceeded {S3_MAX_PARTS} parts"));
            break;
        }
        let part_len = part_bytes.len() as u64;
        match native
            .part_strong(
                &target,
                &upload_id,
                part_num,
                part_len,
                None,
                reqwest013::Body::from(part_bytes),
            )
            .await
        {
            Ok(strong_etag) => {
                let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = auth.record_part(&op, part_num, part_len, &strong_etag) {
                    upload_err = Some(e);
                    break;
                }
            }
            Err(e) => {
                upload_err = Some(e);
                break;
            }
        }
    }
    drop(part_rx);
    let enc_result = enc_handle.await.context("S3 encoder task join failed")?;
    if let Some(e) = upload_err {
        abort_pre_arm(format!("part upload failed before arm: {e:#}")).await;
        return Err(e);
    }
    let (logical_len, wire_len, wire_b3) = match enc_result {
        Ok(v) => v,
        Err(e) => {
            abort_pre_arm(format!("encoder failed before arm: {e:#}")).await;
            return Err(e);
        }
    };

    // 4. EOF alone NEVER authorizes publication: wait for explicit commit signal.
    if let Err(e) = commit.await {
        abort_pre_arm(format!("upload uncommitted: {e}")).await;
        return Err(e.into());
    }

    // 5. Seal + durable CAS Arm BEFORE single conditional CompleteMultipartUpload.
    let sealed_res = {
        let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
        auth.seal(&op, wire_len, &wire_b3, logical_len)
    };
    let sealed_parts = match sealed_res {
        Ok(parts) => parts,
        Err(e) => {
            abort_pre_arm(format!("seal failed before arm: {e:#}")).await;
            return Err(e);
        }
    };
    {
        let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
        auth.arm_complete(&op)?;
    }
    let part_list: Vec<(i32, String)> = sealed_parts
        .into_iter()
        .map(|p| (p.part_number, p.strong_etag))
        .collect();

    // 6. Single conditional CompleteMultipartUpload (If-None-Match: *).
    match native
        .complete_conditional(&target, &upload_id, &part_list, true, None)
        .await
    {
        CompleteOutcome::Positive { strong_etag, .. } => {
            {
                let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                auth.record_complete_positive(&op, &strong_etag)?;
            }
            // 7. Independent positive strong-ETag bounded readback verification.
            let verified_etag = match native
                .verify_bounded_readback(&target, wire_len, &wire_b3, &strong_etag)
                .await
            {
                Ok(etag) => etag,
                Err(e) => {
                    let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = auth.record_unknown(&op, &format!("readback failed: {e:#}"));
                    return Err(e);
                }
            };
            {
                let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                auth.record_verified(&op, &verified_etag, &wire_b3)?;
            }
            if let Some(pl) = plan {
                let pp = db.3.preprocess.clone();
                let logical_clone = logical_path.clone();
                let target_clone = target.clone();
                let stat = db
                    .call(move |s| {
                        pp.verify_s3_single_pass_mapping(
                            s,
                            &logical_clone,
                            &target_clone,
                            wire_len,
                            pl.encrypt,
                        )?;
                        let st = pp
                            .stat_logical(s, &logical_clone)?
                            .context("published S3 single-pass logical file missing")?;
                        ensure!(
                            st.file && st.size == logical_len,
                            "published S3 logical extent differs"
                        );
                        Ok(st)
                    })
                    .await?;
                Ok(stat)
            } else {
                let target_clone = target.clone();
                db.call(move |s| {
                    let st = s
                        .stat(&target_clone)?
                        .context("published S3 raw file missing")?;
                    ensure!(st.file && st.size == wire_len, "published S3 raw extent differs");
                    Ok(st)
                })
                .await
            }
        }
        CompleteOutcome::PreconditionFailed412 {
            status,
            code,
            message,
        } => {
            {
                let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                auth.record_complete_conflict_412(
                    &op,
                    &format!("HTTP {status} code={code:?} message={message:?}"),
                )?;
            }
            let authorized = {
                let auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                auth.authorize_precise_abort(&op)
            };
            if let Ok((abort_target, abort_uid)) = authorized {
                if native.abort(&abort_target, &abort_uid).await.is_ok() {
                    let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = auth.record_aborted(&op, "precisely aborted after 412 PreconditionFailed");
                }
            }
            Err(DestinationChanged.into())
        }
        CompleteOutcome::Unknown { reason } => {
            // NEVER abort, retry, or delete on Unknown!
            let mut auth = auth_arc.lock().unwrap_or_else(|e| e.into_inner());
            let _ = auth.record_unknown(&op, &reason);
            anyhow::bail!(
                "S3 CompleteMultipartUpload outcome unknown (HOLD; evidence preserved): {reason}"
            );
        }
    }
}

/// Explicit capability gate for conditional/no-clobber Serve publications.
/// Providers whose conditional create/replace/receipt cannot be proved on the
/// wire (such as FTP/SFTP) return explicit `HOLD` rather than faking rename success.
#[allow(dead_code)]
pub(super) fn check_conditional_publish_capability(store: &Store, rule: &Publication) -> Result<()> {
    let caps = store.upload_capabilities();
    match rule {
        Publication::Replace => Ok(()),
        Publication::Create => caps.require_conditional_create().map_err(|r| anyhow::anyhow!("conditional create HOLD ({}): {r}", caps.provider)),
        Publication::Conditional(_) => caps.require_conditional_replace().map_err(|r| anyhow::anyhow!("conditional replace HOLD ({}): {r}", caps.provider)),
    }
}

/// A counted one-shot input. The HTTP Pipe already checks its own checksum
/// contract; do not calculate a second logical digest here. The shared native
/// stage measures the wire digest and performs its independent disk readback.
struct CryptIngressInput<R>{reader:R,expected:Option<u64>,received:u64}
impl<R:std::io::Read> std::io::Read for CryptIngressInput<R>{
    fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
        let n=self.reader.read(b)?;
        self.received=self.received.checked_add(n as u64).ok_or_else(||std::io::Error::other("upload extent overflow"))?;
        if self.expected.is_some_and(|v|self.received>v){return Err(std::io::Error::other("excess upload data"))}
        Ok(n)
    }
}

struct SyncDuplexWriter {
    tx: DuplexStream,
    written: u64,
}
impl std::io::Write for SyncDuplexWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        cloudsync_transfer_io::wait(self.tx.write_all(buf))?;
        self.written = self
            .written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::other("encoded wire extent overflow"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        cloudsync_transfer_io::wait(self.tx.flush())
    }
}

/// Single-pass, zero-local-spool known-length crypt-only fresh create for
/// qualified WebDAV backends (OUT-22). Streams encrypted chunks directly to a
/// unique WebDAV stage PUT (`Content-Length`, `If-None-Match: *`), verifies
/// independent stage readback, durably arms `serve_webdav_move_v1` BEFORE
/// dispatching `MOVE Overwrite: F`, and commits only after final target readback.
async fn write_fresh_webdav_crypt(
    db: Backend,
    p: String,
    target: String,
    rx: DuplexStream,
    commit: oneshot::Receiver<()>,
    plain_len: u64,
    rule: Publication,
) -> Result<Stat> {
    ensure!(rule.new_only(), "only a fresh crypt create may use this WebDAV route");
    check_conditional_publish_capability(db.0.as_ref(), &rule)?;
    let journal = db
        .3
        .webdav_ingress
        .clone()
        .context("qualified durable WebDAV MOVE journal unavailable")?;
    journal.gate(&target)?;
    let wire_len = wps365_sdk::transform::RcloneCrypt::encrypted_size(plain_len);
    let (enc_tx, enc_rx) = tokio::io::duplex(BLOCK);
    let pp_enc = db.3.preprocess.clone();
    let encoder = cloudsync_base::transfer::dispatch::spawn(move || {
        let mut source = CryptIngressInput {
            reader: cloudsync_base::transfer::dispatch::Input(rx),
            expected: Some(plain_len),
            received: 0,
        };
        let mut sink = SyncDuplexWriter {
            tx: enc_tx,
            written: 0,
        };
        let encoded = pp_enc.encode_fresh_crypt_ingress(&mut source, &mut sink)?;
        cloudsync_transfer_io::wait(sink.tx.shutdown())?;
        ensure!(source.received == plain_len, "incomplete upload");
        ensure!(
            encoded == wire_len && sink.written == wire_len,
            "encrypted WebDAV ingress extent differs"
        );
        Ok::<_, anyhow::Error>(encoded)
    });
    let wire_stream = ReaderStream::with_capacity(enc_rx, BLOCK);
    let store = db.0.clone();
    let stage_target = target.clone();
    let stage_fut = async move { store.serve_webdav_stage_stream(&stage_target, wire_len, wire_stream).await };
    let (enc_res, stage_res) = tokio::join!(encoder, stage_fut);
    let (stage_path, wire_digest) = stage_res?;
    enc_res??;
    // EOF and even a complete staged PUT alone never authorize MOVE publication.
    commit.await?;
    let expected = cloudsync_base::ordinary_file::Identity {
        size: wire_len,
        digest: wire_digest,
    };
    let stage_for_prepare = stage_path.clone();
    let target_for_prepare = target.clone();
    let expected_for_prepare = expected.clone();
    let prepared = db
        .call(move |s| {
            s.serve_webdav_prepare_stage_move(&stage_for_prepare, &target_for_prepare, &expected_for_prepare, false)
        })
        .await?;
    let pp = db.3.preprocess.clone();
    db.write(move |s| {
        rule.check_with_preprocess(s, &p, &pp)?;
        ensure!(
            pp.webdav_fresh_crypt_ingress_target(s, &p)?.as_deref() == Some(target.as_str()),
            DestinationChanged
        );
        // `direct_webdav_finish` invokes `journal.arm` BEFORE dispatching the
        // single prepared `MOVE Overwrite: F`, confirms stage disappearance, and
        // performs independent full readback of the published target.
        let (armed, published) = s.direct_webdav_finish(prepared, |witness| journal.arm(witness, plain_len))?;
        ensure!(
            published.stamp.size == wire_len && published.digest() == expected.digest,
            "published WebDAV encrypted extent or digest differs"
        );
        pp.verify_fresh_crypt_mapping(s, &p, &target, wire_len)?;
        journal.commit(armed, &published)?;
        let logical = pp.stat_logical(s, &p)?.context("published WebDAV crypt file missing")?;
        ensure!(logical.file && logical.size == plain_len, "published WebDAV crypt logical extent differs");
        Ok(logical)
    })
    .await
}

// One native stage for both literal and reversibly mapped fresh raw names.
// Only the already-admitted physical leaf changes; the journal, held stage,
// independent readback and no-clobber publication remain the same operation.
#[cfg(windows)]
async fn write_fresh_local_raw(db:Backend,p:String,target:String,mut rx:DuplexStream,commit:oneshot::Receiver<()>,len:Option<u64>,rule:Publication,mapped:bool)->Result<Stat>{
    let begin_path=target.clone();
    let journal=db.3.raw_ingress.clone().context("qualified durable Local create unavailable")?;
    let mut stage=db.call(move|s|{
        let Store::Local(root)=s else{anyhow::bail!("local ingress provider changed")};
        if mapped{if let Some((parent,_))=begin_path.rsplit_once('/'){s.mkdir(parent)?;}}
        cloudsync_engine::local_ingress::LocalIngress::begin(root,&begin_path,journal)
    }).await?;
    let mut buf=vec![0u8;BLOCK];
    loop{let n=rx.read(&mut buf).await?;if n==0{break}stage.append(&buf[..n],len).await?;}
    commit.await?;
    // Consume exact ingress stage readback outside global publish lock.
    let stage=db.call(move |_|stage.seal(len)).await?;
    let pp=db.3.preprocess.clone();
    db.write(move|s|{
        if mapped{
            rule.check_with_preprocess(s,&p,&pp)?;
            ensure!(pp.local_fresh_name_mapped_ingress_target(s,&p)?.as_deref()==Some(target.as_str()),DestinationChanged);
        }else{
            ensure!(pp.raw_upload_route(s,&p)?,DestinationChanged);
            rule.check_with_preprocess(s,&p,&pp)?;
        }
        let Store::Local(root)=s else{anyhow::bail!("local ingress provider changed")};
        let stored=stage.publish_new(root,&target)?;
        if mapped{pp.verify_fresh_encoded_mapping(s,&p,&target,stored.size,false)}else{Ok(stored)}
    }).await
}

#[cfg(windows)]
async fn write_fresh_local_encoded(db:Backend,p:String,target:String,rx:DuplexStream,commit:oneshot::Receiver<()>,len:Option<u64>,rule:Publication,encrypted:bool,strategy:Option<super::preprocess::OneShotCompression>)->Result<Stat>{
    // This private path is admitted only for an actually absent logical target; final publication is native no-clobber.
    ensure!(encrypted||strategy.is_some(),"encoded ingress requires a transform");
    ensure!(strategy.is_none_or(|mode|mode.supports_one_shot()&&len.is_some()),"strict one-shot compression requires exact Content-Length");
    let journal=db.3.raw_ingress.clone().context("qualified durable Local encoded ingress unavailable")?;
    let physical=target.clone();
    let stage=db.call(move|s|{
        let Store::Local(root)=s else{anyhow::bail!("encoded ingress provider changed")};
        if let Some((parent,_))=physical.rsplit_once('/'){s.mkdir(parent)?;}
        cloudsync_engine::local_ingress::LocalIngress::begin(root,&physical,journal)
    }).await?;
    let pp=db.3.preprocess.clone();let logical=p.clone();
    let (stage,received,wire_len)=cloudsync_base::transfer::dispatch::spawn(move||{
        let mut stage=stage;
        let mut source=CryptIngressInput{reader:cloudsync_base::transfer::dispatch::Input(rx),expected:len,received:0};
        let mut compressed=false;
        let wire_len=stage.append_encoded(|out|{
            if let Some(mode)=strategy{
                let (wire,used)=pp.encode_one_shot_compressed(&logical,&mut source,len.context("strict one-shot compression requires exact Content-Length")?,out,mode,encrypted)?;
                compressed=used;Ok(wire)
            }else{pp.encode_fresh_crypt_ingress(&mut source,out)}
        })?;
        ensure!(len.is_none_or(|v|v==source.received),"incomplete upload");
        if !compressed{
            let expected=if encrypted{
                let blocks=source.received.div_ceil(wps365_sdk::transform::CRYPT_BLOCK_DATA_SIZE as u64);
                blocks.checked_mul(wps365_sdk::transform::CRYPT_BLOCK_OVERHEAD as u64)
                    .and_then(|overhead|overhead.checked_add(source.received))
                    .and_then(|size|size.checked_add(wps365_sdk::transform::CRYPT_HEADER_SIZE as u64)).context("encrypted extent overflow")?
            }else{source.received};
            ensure!(wire_len==expected,"uncompressed ingress extent differs");
        }
        Ok::<_,anyhow::Error>((stage,source.received,wire_len))
    }).await??;
    // EOF and even a complete encoded stage alone never authorize publication.
    commit.await?;
    let stage=db.call(move |_|stage.seal(Some(wire_len))).await?;
    let pp=db.3.preprocess.clone();
    db.write(move|s|{
        rule.check_with_preprocess(s,&p,&pp)?;
        let current=if !encrypted{pp.local_fresh_large_compression_ingress_target(s,&p,Some(received))?}
            else if strategy.is_some(){pp.local_fresh_compressed_crypt_ingress_target(s,&p)?}
            else{pp.local_fresh_crypt_ingress_target(s,&p)?};
        ensure!(current.as_deref()==Some(target.as_str()),DestinationChanged);
        let Store::Local(root)=s else{anyhow::bail!("encoded ingress provider changed")};
        let stored=stage.publish_new(root,&target)?;
        ensure!(stored.size==wire_len,"published encoded extent differs");
        let verified=pp.verify_fresh_encoded_mapping(s,&p,&target,wire_len,encrypted)?;
        // Exact consumed plaintext length, the codec's immutable framing, the
        // independent sealed wire readback, actual native receipt and mapping
        // bind this result. Do not decode/re-hash the whole object again under
        // the common publication mutex merely to recover the known extent.
        Ok(Stat{size:received,..verified})
    }).await
}

// Transfer ownership back after the exact final byte, without collecting a part.
fn limited_body(rx: DuplexStream, n: u64) -> (reqwest013::Body, oneshot::Receiver<DuplexStream>) {
    let (tx, return_rx) = oneshot::channel();
    let stream = futures_util::stream::try_unfold(Some((rx, n, tx)), |state| async move {
        let Some((mut rx, left, tx)) = state else {
            return Ok::<_, std::io::Error>(None);
        };
        let mut data = vec![0u8; left.min(BLOCK as u64) as usize];
        rx.read_exact(&mut data).await?;
        let left = left - data.len() as u64;
        let next = if left == 0 {
            let _ = tx.send(rx);
            None
        } else {
            Some((rx, left, tx))
        };
        Ok(Some((bytes::Bytes::from(data), next)))
    });
    (reqwest013::Body::wrap_stream(stream), return_rx)
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use cloudsync_transfer_io::fault::{arm, Fault};
    use std::{collections::BTreeMap, path::Path};

    #[test]
    fn s3_checksum_default_blake3_and_explicit_md5_only() {
        assert_eq!(PipeHash::None.finish(None),(true,None));
        assert_eq!(PipeHash::None.finish(Some("anything")),(false,None));
        let mut b3=PipeHash::Blake3(blake3::Hasher::new());
        b3.update(b"abc");
        assert_eq!(b3.finish(None),(true,Some(blake3::hash(b"abc").to_hex().to_string())));
        let mut md=PipeHash::Md5(Md5::new());md.update(b"abc");
        assert_eq!(md.finish(Some("kAFQmDzST7DWlj99KOF/cg==")),(true,Some("900150983cd24fb0d6963f7d28e17f72".into())));
        let mut wrong=PipeHash::Md5(Md5::new());wrong.update(b"abc");
        assert!(!wrong.finish(Some("1B2M2Y8AsgTpgAmY7PhCfg==")).0);
    }

    fn service_with_recipe(root: &Path, state: &Path, compress: bool, encrypt: bool) -> Backend {
        service_with_strategy(root,state,compress,encrypt,None)
    }
    fn service_with_strategy(root: &Path,state: &Path,compress:bool,encrypt:bool,strategy:Option<&str>) -> Backend {
        service_with_extension_strategy(root,state,compress,encrypt,strategy,None)
    }

    fn service_with_extension_strategy(root: &Path,state: &Path,compress:bool,encrypt:bool,strategy:Option<&str>,extension_rules:Option<&str>) -> Backend {
        let mut options = BTreeMap::from([("root".into(), root.to_str().unwrap().into())]);
        if let Some(rules)=extension_rules{options.insert("extension_rules".into(),rules.into());}
        if compress { options.insert("transform_compress".into(), "zstd".into()); }
        if let Some(mode)=strategy{options.insert("transform_one_shot_compression".into(),mode.into());}
        if encrypt {
            options.insert("transform_encrypt".into(), "true".into());
            options.insert("transform_crypt_password".into(), "owned-serve-crypt-fixture".into());
        }
        let config = cloudsync_store::remote_store::Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options,
            credentials: BTreeMap::new(),
        };
        let store = cloudsync_store::remote_store::OpenStore::open(&config).unwrap();
        let preprocess = super::super::preprocess::Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
        #[cfg(windows)]
        let raw_ingress = {
            let Store::Local(root) = &store else { unreachable!() };
            Some(cloudsync_engine::local_ingress_journal::RawJournal::open(state, root, "", &cloudsync_base::model::digest(b"fault-test")).unwrap())
        };
        Backend(Arc::new(store), String::new(), false, Arc::new(Transfers {
            native: None,
            upload_mode: super::super::UploadMode::Auto,
            mode: DownloadMode::Proxy,
            ttl: Duration::from_secs(60),
            slots: Arc::new(Semaphore::new(4)),
            writer: Default::default(),
            buffers: Arc::new(Semaphore::new(64)),
            parts: super::super::parts::Journal::open(state.to_owned(), 64, 1 << 30).unwrap(),
            #[cfg(windows)]
            raw_ingress,
            mpu_authority: None,
            webdav_ingress: None,
            preprocess: Arc::new(preprocess),
        }))
    }

    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn ordinary_fresh_name_mapped_local_upload_uses_one_native_inode()->Result<()>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
        let base=tempfile::tempdir()?;let base=base.path().canonicalize()?;
        let root=base.join("root");let state=base.join("state");let directory=root.join("reports");
        std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;std::fs::create_dir(&directory)?;
        let db=service_with_extension_strategy(&root,&state,false,false,None,Some("txt=dat,*=blob"));
        let temp=std::env::temp_dir();
        let old_temp=std::fs::read_dir(&temp)?.filter_map(|e|e.ok().map(|e|e.file_name())).collect::<std::collections::BTreeSet<_>>();
        let payload=b"owned normal plain extension mapped report bytes".repeat(1<<18);
        let n=payload.len() as u64;let digest=blake3::hash(&payload).to_hex().to_string();
        for (logical,physical,publication,already) in [("reports/report.txt","reports/report.txt.dat",Publication::Create,0usize),
            ("reports/README","reports/README.blob",Publication::Replace,1usize)]{
            let mut pipe=Pipe::start(db.clone(),logical.into(),Some(n),publication).with_s3_checksum(false);
            let mut admitted=None;let mut observed:Option<(std::path::PathBuf,String)>=None;let mut peak=0;
            for (i,chunk) in payload.chunks(BLOCK).enumerate(){
                pipe.push(chunk).await?;
                assert!(!root.join(physical).exists());
                if i==payload.len()/(2*BLOCK){
                    let conn=cloudsync_workspace_state::open_existing(&state)?;
                    let (relative,native):(String,String)=conn.query_row("SELECT stage,native FROM local_ingress_intent WHERE target=?1 AND phase=1",[physical],|row|Ok((row.get(0)?,row.get(1)?)))?;
                    let stage_path=root.join(&relative);
                    assert_eq!(stage_path.parent(),Some(directory.as_path()));
                    admitted=Some((stage_path,native));
                }
                let mut staged=0;let mut stage_count=0;
                for item in std::fs::read_dir(&directory)?{
                    let item=item?;
                    if item.file_name().to_string_lossy().starts_with(".cloudsync-local-ingress-"){
                        // A Windows DirEntry carries cached directory-enumeration
                        // size, which can lag the already-written exclusive stage.
                        // Observe the actual same native object via the existing
                        // read-attributes-only, share-all mode used by is_active;
                        // never open a second data reader or change its sharing.
                        let path=item.path();
                        let attributes=std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES)
                            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
                            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
                        let meta=attributes.metadata()?;assert!(meta.is_file());
                        let native=cloudsync_store::remote_store::direct_local_file_id(&attributes)?;
                        let witness=(path,native);
                        if let Some(prior)=observed.as_ref(){assert_eq!(prior,&witness)}
                        if let Some(bound)=admitted.as_ref(){assert_eq!(bound,&witness)}
                        observed=Some(witness);stage_count+=1;staged+=meta.len();
                    }
                }
                assert!(stage_count<=1);assert!(std::fs::read_dir(&directory)?.count()<=already+1);peak=peak.max(staged);
                for item in std::fs::read_dir(&temp)?{let item=item?;if !old_temp.contains(&item.file_name())&&item.file_type()?.is_file(){assert!(item.metadata()?.len()<=1<<20,"unexpected full-size OS temp spool");}}
            }
            let(st,got)=pipe.finish(None).await?;assert_eq!(st.size,n);assert_eq!(got.as_deref(),Some(digest.as_str()));
            assert!(peak>n/2,"actual native stage peak {peak} must exceed half of logical {n}");
            assert_eq!(observed,admitted,"live native stage does not match durable owned receipt");
            assert_eq!(std::fs::read_dir(&directory)?.count(),already+1);
            assert!(!root.join(logical).exists());
            let file=std::fs::File::open(root.join(physical))?;
            let native=cloudsync_store::remote_store::direct_local_file_id(&file)?;
            let conn=cloudsync_workspace_state::open_existing(&state)?;
            let (recorded,extent,phase):(String,u64,i64)=conn.query_row("SELECT native,len,phase FROM local_ingress_intent WHERE target=?1",[physical],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
            assert_eq!(admitted.as_ref().map(|(_,id)|id.as_str()),Some(native.as_str()));assert_eq!((recorded,extent,phase),(native,n,4));
            assert_eq!(std::fs::read(root.join(physical))?,payload);
            let pp=db.3.preprocess.clone();let logical=logical.to_owned();
            let bytes=db.call(move|store|{assert_eq!(pp.stat_logical(store,&logical)?.context("mapped logical object missing")?.size,n);pp.read_logical_range(store,&logical,0,n)}).await?;
            assert_eq!(bytes.as_ref(),payload.as_slice());
            eprintln!("ordinary mapped {physical} logical={n} actual_native_stage_peak={peak} receipt_verified=true");
        }
        assert_eq!(std::fs::read_dir(&root)?.count(),1,"directory name was not preserved");
        for item in std::fs::read_dir(&temp)?{let item=item?;if !old_temp.contains(&item.file_name())&&item.file_type()?.is_file(){assert!(item.metadata()?.len()<=1<<20,"unexpected full-size OS temp spool");}}
        eprintln!("ordinary name-map two single native receipt paths each logical={n}; explicit and wildcard");
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn fresh_local_crypt_ingress_rejects_uncommitted_and_colliding_bodies()->Result<()>{
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=root.path().canonicalize()?;let state=state.path().canonicalize()?;
        let db=service_with_recipe(&root,&state,false,true);
        let name="new.txt".to_owned();let physical=root.join("new.txt.bin");
        let mut pipe=Pipe::start(db.clone(),name.clone(),Some(10),Publication::Create);
        pipe.push(b"short").await?;
        assert!(pipe.finish(None).await.is_err());assert!(!physical.exists());
        let mut pipe=Pipe::start(db.clone(),name.clone(),Some(5),Publication::Create).with_s3_checksum(true);
        pipe.push(b"wrong").await?;
        assert!(pipe.finish(Some("not the MD5")).await.is_err());assert!(!physical.exists());
        let mut pipe=Pipe::start(db.clone(),name.clone(),None,Publication::Create);
        pipe.push(b"arrived before commit").await?;
        assert!(!physical.exists());
        let(stat,_)=pipe.finish(None).await?;
        assert_eq!(stat.size,21);assert!(physical.is_file());
        let wire=std::fs::read(&physical)?;
        let crypt=wps365_sdk::transform::RcloneCrypt::new("owned-serve-crypt-fixture",None)?;
        let mut logical=Vec::new();crypt.decrypt(wire.as_slice(),&mut logical)?;
        assert_eq!(logical,b"arrived before commit");
        assert!(std::fs::read_dir(&root)?.all(|e|e.unwrap().file_name()=="new.txt.bin"));
        // A second writer racing this create is never renamed over, even if
        // it has a valid encrypted representation. Use another request name.
        let name="second.txt".to_owned();let second=root.join("second.txt.bin");
        let mut pipe=Pipe::start(db.clone(),name,Some((BLOCK*4) as u64),Publication::Replace);
        let data=vec![b'a';BLOCK];for _ in 0..4{pipe.push(&data).await?;}
        let mut foreign=Vec::new();crypt.encrypt(b"foreign".as_slice(),&mut foreign)?;
        std::fs::write(&second,&foreign)?;
        assert!(pipe.finish(None).await.is_err());assert_eq!(std::fs::read(&second)?,foreign);
        assert_eq!(std::fs::read_dir(&root)?.count(),2);
        // Orphan metadata (no readable logical pair) must not be combined
        // with the new `.bin` generation. No existing object is removed.
        let orphan=root.join("orphan.txt.json");std::fs::write(&orphan,b"unrelated metadata")?;
        let mut pipe=Pipe::start(db.clone(),"orphan.txt".into(),Some(5),Publication::Create);
        let _=pipe.push(b"hello").await;
        assert!(pipe.finish(None).await.is_err());assert_eq!(std::fs::read(&orphan)?,b"unrelated metadata");
        assert!(!root.join("orphan.txt.bin").exists());
        let parts=wps365_sdk::transform::compress_rclone_parts("orphan-data.txt",&vec![b'X';16<<10],6)?;
        let data_path=root.join(&parts.data_name);std::fs::write(&data_path,&parts.data)?;
        let mut pipe=Pipe::start(db.clone(),"orphan-data.txt".into(),Some(5),Publication::Create);
        let _=pipe.push(b"hello").await;
        assert!(pipe.finish(None).await.is_err());assert_eq!(std::fs::read(&data_path)?,parts.data);
        assert!(!root.join("orphan-data.txt.bin").exists());
        // A literal reserved CSCOMP prefix cannot be interpreted as the
        // user's raw plaintext by this crypt-only Serve decoder. Fail before
        // publication instead of creating an unreadable/misdecoded object.
        let magic=wps365_sdk::transform::CS_COMP_MAGIC;
        let mut pipe=Pipe::start(db.clone(),"reserved.txt".into(),Some(magic.len() as u64),Publication::Create);
        let _=pipe.push(magic).await;
        assert!(pipe.finish(None).await.is_err());assert!(!root.join("reserved.txt.bin").exists());
        assert!(std::fs::read_dir(&root)?.all(|e|!e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-local-ingress-")));
        Ok(())
    }

    /// The actual Pipe worker, one-shot pseudorandom body, exact same native
    /// receiving inode published and independently decrypted. Run with empty
    /// private TEMP/TMP and one test thread; census includes OS temp files as
    /// well as the destination directory, without allocating a whole body.
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="explicit owned 512 MiB physical stage profile"]
    async fn fresh_local_crypt_ingress_512_mib_single_final_inode()->Result<()>{
        assert_fresh_single_wire_512(false,true,false).await
    }
    #[cfg(windows)]
    async fn assert_fresh_single_wire_512(compress:bool,encrypted:bool,compressible_prefix:bool)->Result<()>{
        use std::io::Write;
        let base=tempfile::tempdir()?;let base=base.path().canonicalize()?;
        let root=base.join("root");let state=base.join("state");
        std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;
        let db=service_with_recipe(&root,&state,compress,encrypted);
        let temp=std::env::temp_dir();
        let old_temp=std::fs::read_dir(&temp)?.filter_map(|e|e.ok().map(|e|e.file_name())).collect::<std::collections::BTreeSet<_>>();
        let n=512u64<<20;let logical="fresh.binless".to_owned();
        let physical_name=if encrypted{"fresh.binless.bin"}else{"fresh.binless"};
        let physical=root.join(physical_name);
        let mut pipe=Pipe::start(db.clone(),logical.clone(),Some(n),if compress{Publication::Replace}else{Publication::Create}).with_s3_checksum(false);
        let mut seed=blake3::Hasher::new();seed.update(b"owned crypt one-shot 512 MiB");let mut stream=seed.finalize_xof();
        let mut buffer=vec![0u8;BLOCK];let mut want=blake3::Hasher::new();let mut peak=0u64;let mut samples=0usize;
        let mut admitted_native=None;
        for i in 0..n/BLOCK as u64{
            if compress&&i%4!=3&&(i!=0||compressible_prefix){buffer.fill(b'X')}else{stream.fill(&mut buffer)}
            want.update(&buffer);pipe.push(&buffer).await?;
            if i==n/(2*BLOCK as u64){
                let connection=cloudsync_workspace_state::open_existing(&state)?;
                let admitted:String=connection.query_row("SELECT native FROM local_ingress_intent WHERE target=?1 AND phase=1",[physical_name],|row|row.get(0))?;
                admitted_native=Some(admitted);
            }
            if i%16==0 || i+1==n/BLOCK as u64{
                assert!(!physical.exists(),"logical final became visible before commit");
                let mut stage=0u64;let mut files=0;
                for entry in std::fs::read_dir(&root)?{
                    let entry=entry?;let metadata=entry.metadata()?;
                    assert!(entry.file_name().to_string_lossy().starts_with(".cloudsync-local-ingress-"));
                    if metadata.is_file(){files+=1;stage+=metadata.len();}
                }
                assert!(files<=1,"multiple private final inodes");peak=peak.max(stage);
                for entry in std::fs::read_dir(&temp)?{
                    let entry=entry?;
                    if !old_temp.contains(&entry.file_name())&&entry.file_type()?.is_file(){
                        assert!(entry.metadata()?.len()<=1<<20,"unexpected full-size OS temp ingress or wire spool");
                    }
                }
                samples+=1;
            }
        }
        let want=want.finalize().to_hex().to_string();
        let(stat,digest)=pipe.finish(None).await?;assert_eq!(stat.size,n);assert_eq!(digest.as_deref(),Some(want.as_str()));
        assert!(peak>1<<20&&samples>=100);assert_eq!(std::fs::read_dir(&root)?.count(),1);
        let physical_path=physical.clone();let want_copy=want.clone();
        let expect_compressed=compress&&compressible_prefix;
        let (wire,native)=db.call(move |_|{
            struct DigestSink(blake3::Hasher,u64);
            impl Write for DigestSink{fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.0.update(b);self.1+=b.len() as u64;Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
            let file=std::fs::File::open(&physical_path)?;
            let size=file.metadata()?.len();let native=cloudsync_store::remote_store::direct_local_file_id(&file)?;
            let mut sink=DigestSink(blake3::Hasher::new(),0);
            use wps365_sdk::transform::{self,BoundedDecodeBudget,CompressModeV2,TransformEffectiveV2};
            let key=encrypted.then(||transform::RcloneCrypt::new("owned-serve-crypt-fixture",None)).transpose()?;
            let legacy=Some(TransformEffectiveV2{encrypt:encrypted,compress:if compress{CompressModeV2::Zstd}else{CompressModeV2::Off}});
            if expect_compressed{assert!(size>100<<20&&size<n/2,"expected compressed mixed-content wire")}
            else{assert_eq!(size,if encrypted{transform::RcloneCrypt::encrypted_size(n)}else{n});}
            let budget=BoundedDecodeBudget{max_cipher_bytes:size,max_decoded_bytes:n,max_intermediate_bytes:size,max_peak_bytes:size+n,max_zstd_window_log:27};
            let (plain,tag)=transform::decode_self_describing_reader_bounded(cloudsync_transfer_io::file::input(&file)?,size,&mut sink,key.as_ref(),legacy,budget)?;
            assert_eq!(tag,match(expect_compressed,encrypted){(true,true)=>"zstd+crypt",(true,false)=>"zstd",(false,true)=>"crypt",(false,false)=>"plain"});
            assert_eq!(plain,n);assert_eq!(sink.1,n);assert_eq!(sink.0.finalize().to_hex().as_str(),want_copy);
            Ok((size,native))
        }).await?;
        let connection=cloudsync_workspace_state::open_existing(&state)?;
        let (recorded,extent,phase):(String,u64,i64)=connection.query_row("SELECT native,len,phase FROM local_ingress_intent WHERE target=?1",[physical_name],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
        assert_eq!(admitted_native.as_deref(),Some(native.as_str()));
        assert!(peak>wire/2,"substantial final stage was not observed");
        assert_eq!((recorded,extent,phase),(native,wire,4));
        eprintln!("encoded ingress logical={n} wire={wire} encrypted={encrypted} compressed={expect_compressed} samples={samples} peak_stage_logical_bytes={peak} final_native_receipt=true");
        Ok(())
    }
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn reserved_scratch_raw_wire_and_transform_namespace_gates()->Result<()>{
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=root.path().canonicalize()?;let state=state.path().canonicalize()?;
        let db=service_with_recipe(&root,&state,false,false);
        let probe=format!(".cloudsync-connection-test-{}","12".repeat(16));
        // Test-owned opaque probe bytes; a codec header must not change their
        // raw length, lookup, readback or deletion.
        let mut opaque=wps365_sdk::transform::CRYPT_MAGIC.to_vec();opaque.resize(180,b'x');
        let mut pipe=Pipe::start(db.clone(),probe.clone(),Some(opaque.len() as u64),Publication::Create);
        pipe.push(&opaque).await?;let(st,_)=pipe.finish(None).await?;assert_eq!(st.size,opaque.len() as u64);
        let pp=db.3.preprocess.clone();let name=probe.clone();let n=opaque.len() as u64;
        let got=db.call(move|s|{
            assert_eq!(pp.stat_logical(s,&name)?.context("missing literal scratch")?.size,n);
            assert!(pp.stored_as_is(s,&name)?);
            pp.read_logical_range(s,&name,0,n)
        }).await?;
        assert_eq!(got.as_ref(),opaque.as_slice());
        let pp=db.3.preprocess.clone();let name=probe.clone();db.write(move|s|pp.delete_logical(s,&name)).await?;
        assert!(!root.join(&probe).exists());
        let tmp=format!(".cloudsync-upload-{}","34".repeat(16));let plain=b"owned raw scratch payload".repeat(2048);
        let mut pipe=Pipe::start(db.clone(),tmp.clone(),Some(plain.len() as u64),Publication::Create);
        pipe.push(&plain).await?;pipe.finish(None).await?;
        let old_native=cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join(&tmp))?)?;
        let pp=db.3.preprocess.clone();let from=tmp.clone();
        db.write(move|s|super::super::backend::transfer_logical(s,&pp,&from,"plain.dat",true)).await?;
        assert!(!root.join(&tmp).exists());assert_eq!(std::fs::read(root.join("plain.dat"))?,plain);
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root.join("plain.dat"))?)?,old_native);
        assert_eq!(std::fs::read_dir(&root)?.count(),1,"raw native movement left another file");
        // Separate owned fixture with active actual crypt policy. One already
        // present raw private scratch is not an authenticated transform.
        // Only test the defensive post-fix admission; no prior unsafe route.
        let root2=tempfile::tempdir()?;let state2=tempfile::tempdir()?;
        let root2=root2.path().canonicalize()?;let state2=state2.path().canonicalize()?;
        let db2=service_with_recipe(&root2,&state2,false,true);
        let new_tmp=format!(".cloudsync-upload-{}","56".repeat(16));
        let mut rejected=Pipe::start(db2.clone(),new_tmp.clone(),Some(plain.len() as u64),Publication::Create);
        let _=rejected.push(&plain).await;
        assert!(rejected.finish(None).await.is_err(),"transformed reserved scratch unexpectedly admitted");
        assert_eq!(std::fs::read_dir(&root2)?.count(),0,"held scratch allocated disk stage or codec alias");
        // Existing synthetic ordinary target uses the real qualified crypt
        // ingress and must remain exactly the same after both denied verbs.
        let old=b"owned independent encrypted payload".repeat(300);
        let mut encoded=Pipe::start(db2.clone(),"protected.txt".into(),Some(old.len() as u64),Publication::Create);
        encoded.push(&old).await?;encoded.finish(None).await?;
        let wire=root2.join("protected.txt.bin");let old_wire=std::fs::read(&wire)?;
        assert!(old_wire.starts_with(wps365_sdk::transform::CRYPT_MAGIC));
        let wire_id=cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(&wire)?)?;
        let retained=format!(".cloudsync-upload-{}","78".repeat(16));std::fs::write(root2.join(&retained),&plain)?;
        let retained_id=cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root2.join(&retained))?)?;
        for moving in [false,true]{
            let pp=db2.3.preprocess.clone();let from=retained.clone();
            let result=db2.write(move|s|super::super::backend::transfer_logical(s,&pp,&from,"protected.txt",moving)).await;
            assert!(result.is_err(),"unqualified reserved transfer accepted");
            assert_eq!(std::fs::read(&wire)?,old_wire);
            assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(&wire)?)?,wire_id);
            assert_eq!(std::fs::read(root2.join(&retained))?,plain);
            assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&std::fs::File::open(root2.join(&retained))?)?,retained_id);
            assert!(!root2.join("protected.txt").exists());
            assert_eq!(std::fs::read_dir(&root2)?.count(),2);
        }
        let pp=db2.3.preprocess.clone();let from=retained.clone();let n=plain.len() as u64;
        let got=db2.call(move|s|pp.read_logical_range(s,&from,0,n)).await?;assert_eq!(got.as_ref(),plain.as_slice());
        let pp=db2.3.preprocess.clone();db2.write(move|s|pp.delete_logical(s,&retained)).await?;
        assert_eq!(std::fs::read_dir(&root2)?.count(),1);
        let pp=db2.3.preprocess.clone();let n=old.len() as u64;
        let got=db2.call(move|s|pp.read_logical_range(s,"protected.txt",0,n)).await?;assert_eq!(got.as_ref(),old.as_slice());
        eprintln!("RESERVED_RAW_POLICY opaque probe, same native raw move, transformed denial and old native preservation");
        Ok(())
    }
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn strict_one_shot_prefix_matches_fixed_choice_and_unknown_length_holds()->Result<()>{
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=root.path().canonicalize()?;let state=state.path().canonicalize()?;
        let db=service_with_recipe(&root,&state,true,true);
        assert_eq!(db.3.preprocess.summary_json()["one_shot_compression"],"bounded-prefix");
        for random_prefix in [false,true]{
            let name=if random_prefix{"random-first.txt"}else{"plain-first.txt"};let mut data=vec![b'Z';2<<20];
            if random_prefix{let mut b3=blake3::Hasher::new();b3.update(b"prefix-only entropy");b3.finalize_xof().fill(&mut data[..64<<10]);}
            let mut pipe=Pipe::start(db.clone(),name.into(),Some(data.len() as u64),Publication::Replace);
            for chunk in data.chunks(BLOCK){pipe.push(chunk).await?;}
            let(stat,_)=pipe.finish(None).await?;assert_eq!(stat.size,data.len() as u64);
            let wire=std::fs::read(root.join(format!("{name}.bin")))?;
            let plain_wire=wps365_sdk::transform::RcloneCrypt::encrypted_size(data.len() as u64);
            if random_prefix{assert_eq!(wire.len() as u64,plain_wire)}else{assert!((wire.len() as u64)<plain_wire/2)}
            let pp=db.3.preprocess.clone();let logical=name.to_owned();let size=data.len() as u64;
            let decoded=db.call(move|s|pp.read_logical_range(s,&logical,0,size)).await?;
            assert_eq!(decoded.as_ref(),data.as_slice());
            let mut replace=Pipe::start(db.clone(),name.into(),Some(4),Publication::Replace);
            let _=replace.push(b"redo").await;
            assert!(replace.finish(None).await.is_err(),"unqualified existing transformed replacement must HOLD");
            assert_eq!(std::fs::read(root.join(format!("{name}.bin")))?,wire);
        }
        // Compression header needs the exact length before authenticated
        // encryption. No unsafe post-hoc patch, downgrade or replay fallback.
        let mut pipe=Pipe::start(db.clone(),"unknown.txt".into(),None,Publication::Create);
        let _=pipe.push(b"unknown length").await;assert!(pipe.finish(None).await.is_err());
        assert!(!root.join("unknown.txt.bin").exists());
        assert!(db.begin("multipart.txt").await.is_err(),"strict transformed multipart must not retain a full replay");
        let connection=cloudsync_workspace_state::open_existing(&state)?;
        let (committed,other):(u64,u64)=connection.query_row("SELECT sum(CASE WHEN phase=4 THEN 1 ELSE 0 END),sum(CASE WHEN phase<>4 THEN 1 ELSE 0 END) FROM local_ingress_intent",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!((committed,other),(2,0),"strict one-shot allocated logical replay or unknown stage");
        assert_eq!(std::fs::read_dir(&root)?.count(),2);
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="explicit owned 512 MiB strict one-shot compression profile"]
    async fn strict_one_shot_prefix_512_mib_single_final_inode()->Result<()>{
        assert_fresh_single_wire_512(true,true,true).await
    }
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn large_compression_only_threshold_and_legacy_pair_hold()->Result<()>{
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=root.path().canonicalize()?;let state=state.path().canonicalize()?;
        let db=service_with_recipe(&root,&state,true,false);
        let pp=db.3.preprocess.clone();
        db.call(move|s|{
            let cutoff=256u64<<20;
            assert!(pp.local_fresh_large_compression_ingress_target(s,"file.txt",None)?.is_none());
            assert!(pp.local_fresh_large_compression_ingress_target(s,"file.txt",Some(cutoff-1))?.is_none());
            assert!(pp.local_fresh_large_compression_ingress_target(s,"file.txt",Some(cutoff))?.is_none());
            assert_eq!(pp.local_fresh_large_compression_ingress_target(s,"file.txt",Some(cutoff+1))?.as_deref(),Some("file.txt"));
            Ok(())
        }).await?;
        let mut pipe=Pipe::start(db.clone(),"pair.txt".into(),Some(4096),Publication::Create);
        let _=pipe.push(&[b'X';4096]).await;
        assert!(pipe.finish(None).await.is_err(),"small compression pair must not be silently recoded");
        let mut boundary=Pipe::start(db.clone(),"boundary.txt".into(),Some(256u64<<20),Publication::Create);
        let _=boundary.push(b"not a completed body").await;
        assert!(boundary.finish(None).await.is_err());
        let conn=cloudsync_workspace_state::open_existing(&state)?;
        let rows:u64=conn.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get(0))?;
        assert_eq!(rows,0,"legacy pair route allocated ingress");
        assert_eq!(std::fs::read_dir(&root)?.count(),0);
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="explicit owned 512 MiB compression-only single-stage profile"]
    async fn fresh_local_large_compression_only_512_mib_single_final_inode()->Result<()>{
        assert_fresh_single_wire_512(true,false,true).await
    }
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="explicit owned 512 MiB large compression-only raw fallback profile"]
    async fn fresh_local_large_compression_only_raw_fallback_512_mib_single_final_inode()->Result<()>{
        assert_fresh_single_wire_512(true,false,false).await
    }

    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn exact_adaptive_one_shot_and_compression_only_hold_without_ingress()->Result<()>{
        for (encrypt,mode) in [(true,Some("exact-adaptive")),(false,None),(false,Some("always"))]{
            let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
            let root=root.path().canonicalize()?;let state=state.path().canonicalize()?;
            let db=service_with_strategy(&root,&state,true,encrypt,mode);
            // A foreign previous object must be preserved; the unsupported
            // path may not allocate a stage for an absent or existing target.
            std::fs::write(root.join("old.txt"),b"pre-existing bytes")?;
            for (name,rule) in [("new.txt",Publication::Create),("old.txt",Publication::Replace)]{
                let mut pipe=Pipe::start(db.clone(),name.into(),Some(6),rule);
                let _=pipe.push(b"change").await;
                assert!(pipe.finish(None).await.is_err());
            }
            assert!(db.begin("multipart.txt").await.is_err());
            assert_eq!(std::fs::read(root.join("old.txt"))?,b"pre-existing bytes");
            assert_eq!(std::fs::read_dir(&root)?.count(),1);
            let journal=cloudsync_workspace_state::open_existing(&state)?;
            let count:u64=journal.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get(0))?;
            assert_eq!(count,0,"held path allocated ingress");
        }
        Ok(())
    }

    /// An upload to a service with a local folder: the error is reported, the old
    /// file stays, no unfinished file is listed, and the next attempt works.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_disk_fault_during_an_upload_keeps_the_old_file_and_a_retry_succeeds() {
        let text = |seed: u8| blake3::Hasher::new().update(&[seed]).finalize_xof();
        let text = |seed| { let mut bytes = vec![0u8; 300_000]; text(seed).fill(&mut bytes); bytes };
        let old=text(1);
        for (compress,encrypt) in [(false,false),(false,true),(true,true)] {
            if !cfg!(windows)&&encrypt{continue}
            let mut new=text(2);
            if compress{new[..64<<10].fill(b'X');}
            for existing in [true, false] {
                if encrypt&&existing{continue} // Existing transformed replacement is explicitly held and separately tested.
                for fault in [Fault::Full(0), Fault::Full(40_000), Fault::NoProgress, Fault::Sync] {
                    let what = format!("compress={compress} encrypt={encrypt} existing={existing} {fault:?}");
                    let (root, state) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
                    let db = service_with_recipe(root.path(), &state.path().canonicalize().unwrap(), compress,encrypt);
                    let upload = |content: Vec<u8>, rule: Publication| {
                        let db = db.clone();
                        async move {
                            let mut pipe = Pipe::start(db, "file.txt".into(), Some(content.len() as u64), rule);
                            for part in content.chunks(BLOCK) {
                                // The writer ends early when the disk is full.
                                if pipe.push(part).await.is_err() { break; }
                            }
                            pipe.finish(None).await
                        }
                    };
                    let rule = || if existing { Publication::Replace } else { Publication::Create };
                    let stored = || async {
                        let listed = db.call(|s| s.list("")).await.unwrap();
                        let visible: Vec<_> = listed.into_iter().filter(|name| !super::super::backend::temporary(name)).collect();
                        let pp = db.3.preprocess.clone();
                        let read = db.call(move |s| match pp.stat_logical(s, "file.txt")? {
                            Some(stat) => Ok(Some(pp.read_logical_range(s, "file.txt", 0, stat.size)?.to_vec())),
                            None => Ok(None),
                        }).await.unwrap();
                        (visible, read)
                    };
                    if existing { upload(old.clone(), Publication::Create).await.unwrap(); }
                    let before = stored().await;
                    assert_eq!(before.1.as_ref(), existing.then_some(&old), "{what}");
                    let disk = arm(root.path(), fault);
                    assert!(upload(new.clone(), rule()).await.is_err(), "{what} was not reported");
                    assert!(disk.hits() > 0, "{what} did not happen");
                    drop(disk);
                    assert!(stored().await == before, "{what} changed the stored files");
                    upload(new.clone(), rule()).await.unwrap();
                    assert!(stored().await.1.as_ref() == Some(&new), "{what}: the retry stored something else");
                }
            }
        }
    }

    // ---- OUT-21 Owned Loopback S3 Single-Pass MPU Qualification Suite ----
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum S3Fault {
        None,
        Http503OnComplete,
        InvalidXml200OnComplete,
        DropOnBegin,
    }

    struct LoopbackS3State {
        root: std::path::PathBuf,
        bucket: String,
        fault: S3Fault,
        objects: BTreeMap<String, (std::path::PathBuf, u64, String)>,
        uploads: BTreeMap<String, (String, BTreeMap<i32, (std::path::PathBuf, u64, String)>)>,
        aborted_ids: Vec<String>,
        part_sizes: Vec<u64>,
        complete_calls: usize,
    }

    async fn spawn_owned_loopback_s3(
        root: std::path::PathBuf,
        bucket: String,
    ) -> Result<(String, Arc<std::sync::Mutex<LoopbackS3State>>, tokio::task::JoinHandle<()>)> {
        use axum::{
            extract::{Query, Request, State},
            http::{header, Method, StatusCode},
            response::Response,
            Router,
        };
        let state = Arc::new(std::sync::Mutex::new(LoopbackS3State {
            root,
            bucket,
            fault: S3Fault::None,
            objects: BTreeMap::new(),
            uploads: BTreeMap::new(),
            aborted_ids: Vec::new(),
            part_sizes: Vec::new(),
            complete_calls: 0,
        }));

        async fn handle(
            State(st): State<Arc<std::sync::Mutex<LoopbackS3State>>>,
            Query(q): Query<BTreeMap<String, String>>,
            req: Request,
        ) -> Response {
            let method = req.method().clone();
            let raw_path = req.uri().path().trim_start_matches('/').to_owned();
            let headers = req.headers().clone();
            let bucket = st.lock().unwrap().bucket.clone();
            let key = raw_path
                .strip_prefix(&format!("{bucket}/"))
                .unwrap_or("")
                .to_owned();

            // ListObjectsV2
            if method == Method::GET && (raw_path == bucket || raw_path == format!("{bucket}/")) {
                let prefix = q.get("prefix").cloned().unwrap_or_default();
                let items: Vec<(String, u64, String)> = {
                    let g = st.lock().unwrap();
                    g.objects
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .map(|(k, (_, sz, etag))| (k.clone(), *sz, etag.clone()))
                        .collect()
                };
                let mut xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{bucket}</Name><Prefix>{prefix}</Prefix><KeyCount>{}</KeyCount><IsTruncated>false</IsTruncated>",
                    items.len()
                );
                for (k, sz, etag) in items {
                    let esc = quick_xml::escape::escape(etag.as_str());
                    xml.push_str(&format!(
                        "<Contents><Key>{k}</Key><Size>{sz}</Size><ETag>{esc}</ETag><LastModified>2027-01-02T00:00:00.000Z</LastModified></Contents>"
                    ));
                }
                xml.push_str("</ListBucketResult>");
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(axum::body::Body::from(xml))
                    .unwrap();
            }

            // CreateMultipartUpload
            if method == Method::POST && q.contains_key("uploads") {
                let fault = st.lock().unwrap().fault;
                if fault == S3Fault::DropOnBegin {
                    return Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
                let uid = format!("mpu-{}", uuid::Uuid::new_v4().simple());
                st.lock().unwrap().uploads.insert(uid.clone(), (key.clone(), BTreeMap::new()));
                let xml = format!(
                    "<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                );
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(axum::body::Body::from(xml))
                    .unwrap();
            }

            // UploadPart
            if method == Method::PUT && q.contains_key("uploadId") && q.contains_key("partNumber") {
                let uid = q["uploadId"].clone();
                let pn: i32 = q["partNumber"].parse().unwrap_or(0);
                let part_dir = st.lock().unwrap().root.join("parts");
                let _ = std::fs::create_dir_all(&part_dir);
                let part_file = part_dir.join(format!("{uid}-{pn}.part"));
                let mut f = std::fs::File::create(&part_file).unwrap();
                let mut hasher = blake3::Hasher::new();
                let mut total = 0u64;
                let mut stream = req.into_body().into_data_stream();
                while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
                    let b = chunk.unwrap();
                    std::io::Write::write_all(&mut f, &b).unwrap();
                    hasher.update(&b);
                    total += b.len() as u64;
                }
                let etag = format!("\"{}\"", &hasher.finalize().to_hex()[..32]);
                let mut g = st.lock().unwrap();
                g.part_sizes.push(total);
                if let Some((_, parts)) = g.uploads.get_mut(&uid) {
                    parts.insert(pn, (part_file, total, etag.clone()));
                }
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, etag)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }

            // CompleteMultipartUpload
            if method == Method::POST && q.contains_key("uploadId") {
                let uid = q["uploadId"].clone();
                let if_none_match = headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let fault = {
                    let mut g = st.lock().unwrap();
                    g.complete_calls += 1;
                    g.fault
                };
                if fault == S3Fault::Http503OnComplete {
                    return Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
                if fault == S3Fault::InvalidXml200OnComplete {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/xml")
                        .body(axum::body::Body::from("<broken-xml"))
                        .unwrap();
                }
                let (exists, entry) = {
                    let mut g = st.lock().unwrap();
                    let exists = g.objects.contains_key(&key);
                    if if_none_match.as_deref() == Some("*") && exists {
                        (true, None)
                    } else {
                        (false, g.uploads.remove(&uid))
                    }
                };
                if exists {
                    return Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .header(header::CONTENT_TYPE, "application/xml")
                        .body(axum::body::Body::from(
                            "<Error><Code>PreconditionFailed</Code><Message>object exists</Message></Error>",
                        ))
                        .unwrap();
                }
                let Some((_, parts)) = entry else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(axum::body::Body::empty())
                        .unwrap();
                };
                let obj_dir = st.lock().unwrap().root.join("objects");
                let _ = std::fs::create_dir_all(&obj_dir);
                let obj_file = obj_dir.join(format!("{}.obj", uuid::Uuid::new_v4().simple()));
                let mut out = std::fs::File::create(&obj_file).unwrap();
                let mut combined = blake3::Hasher::new();
                let mut total = 0u64;
                let nparts = parts.len();
                for (_, (pf, sz, _)) in parts {
                    let mut src = std::fs::File::open(&pf).unwrap();
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        let n = std::io::Read::read(&mut src, &mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        std::io::Write::write_all(&mut out, &buf[..n]).unwrap();
                        combined.update(&buf[..n]);
                    }
                    total += sz;
                    let _ = std::fs::remove_file(&pf);
                }
                let etag = format!("\"{}-{}\"", &combined.finalize().to_hex()[..32], nparts);
                st.lock().unwrap().objects.insert(key.clone(), (obj_file, total, etag.clone()));
                let esc = quick_xml::escape::escape(etag.as_str());
                let xml = format!(
                    "<CompleteMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{key}</Key><ETag>{esc}</ETag></CompleteMultipartUploadResult>"
                );
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(axum::body::Body::from(xml))
                    .unwrap();
            }

            // AbortMultipartUpload
            if method == Method::DELETE && q.contains_key("uploadId") {
                let uid = q["uploadId"].clone();
                let mut g = st.lock().unwrap();
                g.aborted_ids.push(uid.clone());
                if let Some((_, parts)) = g.uploads.remove(&uid) {
                    for (_, (pf, _, _)) in parts {
                        let _ = std::fs::remove_file(&pf);
                    }
                }
                return Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }

            // PUT single object (used for orphan test setup)
            if method == Method::PUT {
                let obj_dir = st.lock().unwrap().root.join("objects");
                let _ = std::fs::create_dir_all(&obj_dir);
                let obj_file = obj_dir.join(format!("{}.obj", uuid::Uuid::new_v4().simple()));
                let mut f = std::fs::File::create(&obj_file).unwrap();
                let mut hasher = blake3::Hasher::new();
                let mut total = 0u64;
                let mut stream = req.into_body().into_data_stream();
                while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
                    let b = chunk.unwrap();
                    std::io::Write::write_all(&mut f, &b).unwrap();
                    hasher.update(&b);
                    total += b.len() as u64;
                }
                let etag = format!("\"{}\"", &hasher.finalize().to_hex()[..32]);
                st.lock().unwrap().objects.insert(key, (obj_file, total, etag.clone()));
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, etag)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }

            // DELETE object
            if method == Method::DELETE {
                let removed = st.lock().unwrap().objects.remove(&key);
                if let Some((path, _, _)) = removed {
                    let _ = std::fs::remove_file(path);
                }
                return Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }

            // HEAD / GET object
            if method == Method::HEAD || method == Method::GET {
                let found = st.lock().unwrap().objects.get(&key).cloned();
                let Some((path, sz, etag)) = found else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(axum::body::Body::empty())
                        .unwrap();
                };
                if let Some(im) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                    if im.trim() != etag {
                        return Response::builder()
                            .status(StatusCode::PRECONDITION_FAILED)
                            .body(axum::body::Body::empty())
                            .unwrap();
                    }
                }
                if method == Method::HEAD {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::ETAG, etag)
                        .header(header::CONTENT_LENGTH, sz)
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
                if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        if let Some((s, e)) = spec.split_once('-') {
                            let start: u64 = s.parse().unwrap_or(0);
                            let end: u64 = if e.is_empty() {
                                sz.saturating_sub(1)
                            } else {
                                e.parse::<u64>().unwrap_or(sz.saturating_sub(1)).min(sz.saturating_sub(1))
                            };
                            if start <= end && start < sz {
                                use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
                                let take = end - start + 1;
                                let mut file = tokio::fs::File::open(path).await.unwrap();
                                file.seek(std::io::SeekFrom::Start(start)).await.unwrap();
                                let stream = ReaderStream::with_capacity(file.take(take), 256 * 1024);
                                return Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(header::ETAG, etag)
                                    .header(header::CONTENT_LENGTH, take)
                                    .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{sz}"))
                                    .body(axum::body::Body::from_stream(stream))
                                    .unwrap();
                            }
                        }
                    }
                }
                let file = tokio::fs::File::open(path).await.unwrap();
                let stream = ReaderStream::with_capacity(file, 256 * 1024);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, etag)
                    .header(header::CONTENT_LENGTH, sz)
                    .body(axum::body::Body::from_stream(stream))
                    .unwrap();
            }

            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(axum::body::Body::empty())
                .unwrap()
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let app = Router::new().fallback(handle).with_state(state.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((endpoint, state, handle))
    }

    fn s3_backend(
        endpoint: &str,
        bucket: &str,
        ak: &str,
        sk: &str,
        state_dir: &Path,
        compress: bool,
        encrypt: bool,
    ) -> Result<Backend> {
        let mut options = BTreeMap::from([
            ("endpoint".into(), endpoint.into()),
            ("bucket".into(), bucket.into()),
            ("root".into(), "/".into()),
            ("region".into(), "us-east-1".into()),
            ("access_key_id".into(), ak.into()),
            ("secret_access_key".into(), sk.into()),
            ("disable_ec2_metadata".into(), "true".into()),
            ("disable_config_load".into(), "true".into()),
        ]);
        if compress {
            options.insert("transform_compress".into(), "zstd".into());
        }
        if encrypt {
            options.insert("transform_encrypt".into(), "true".into());
            options.insert("transform_crypt_password".into(), "owned-s3-mpu-fixture-pw".into());
        }
        let config = cloudsync_store::remote_store::Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "s3".into(),
            options,
            credentials: BTreeMap::new(),
        };
        let store = cloudsync_store::remote_store::OpenStore::open(&config)?;
        let native = super::super::native::Native::open(&config, &store)?;
        let preprocess = super::super::preprocess::Preprocessor::load(&config, &Default::default(), &store, "")?;
        let scope = cloudsync_base::model::digest(format!("{endpoint}|{bucket}").as_bytes());
        let conn = cloudsync_workspace_state::open(state_dir)?;
        let mpu_auth = cloudsync_workspace_state::multipart_authority::MpuAuthorityJournal::open(conn, &scope)?;
        Ok(Backend(
            Arc::new(store),
            String::new(),
            false,
            Arc::new(Transfers {
                native,
                upload_mode: super::super::UploadMode::Auto,
                mode: DownloadMode::Proxy,
                ttl: Duration::from_secs(60),
                slots: Arc::new(Semaphore::new(4)),
                writer: Default::default(),
                buffers: Arc::new(Semaphore::new(64)),
                parts: super::super::parts::Journal::open(state_dir.to_owned(), 64, 1 << 30)?,
                #[cfg(windows)]
                raw_ingress: None,
                mpu_authority: Some(Arc::new(std::sync::Mutex::new(mpu_auth))),
                webdav_ingress: None,
                preprocess: Arc::new(preprocess),
            }),
        ))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn out21_s3_single_pass_mpu_known_unknown_412_unknown_orphan_and_startup_sweep() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().canonicalize()?;
        let ak = format!("ak-{}", uuid::Uuid::new_v4().simple());
        let sk = format!("sk-{}", uuid::Uuid::new_v4().simple());
        let (endpoint, srv_state, srv_handle) =
            spawn_owned_loopback_s3(server_dir.path().to_path_buf(), "owned-mpu".into()).await?;

        // 1. Raw known & unknown length
        let state_raw = state_path.join("raw");
        let state_crypt = state_path.join("crypt");
        let state_cc = state_path.join("cc");
        std::fs::create_dir_all(&state_raw)?;
        std::fs::create_dir_all(&state_crypt)?;
        std::fs::create_dir_all(&state_cc)?;

        let db_raw = s3_backend(&endpoint, "owned-mpu", &ak, &sk, &state_raw, false, false)?;
        let raw_payload = b"hello raw s3 single-pass mpu".repeat(200);
        let mut p1 = Pipe::start(db_raw.clone(), "raw-known.dat".into(), Some(raw_payload.len() as u64), Publication::Create);
        p1.push(&raw_payload).await?;
        let (st1, _) = p1.finish(None).await?;
        assert_eq!(st1.size, raw_payload.len() as u64);

        let mut p2 = Pipe::start(db_raw.clone(), "raw-unknown.dat".into(), None, Publication::Create);
        p2.push(&raw_payload).await?;
        let (st2, _) = p2.finish(None).await?;
        assert_eq!(st2.size, raw_payload.len() as u64);

        // 2. Crypt-only known & unknown length
        let db_crypt = s3_backend(&endpoint, "owned-mpu", &ak, &sk, &state_crypt, false, true)?;
        let mut p3 = Pipe::start(db_crypt.clone(), "crypt-unknown.txt".into(), None, Publication::Create);
        p3.push(&raw_payload).await?;
        let (st3, _) = p3.finish(None).await?;
        assert_eq!(st3.size, raw_payload.len() as u64);
        {
            let obj_path = srv_state.lock().unwrap().objects["crypt-unknown.txt.bin"].0.clone();
            let crypt = wps365_sdk::transform::RcloneCrypt::new("owned-s3-mpu-fixture-pw", None)?;
            let mut dec = Vec::new();
            crypt.decrypt(std::fs::File::open(obj_path)?, &mut dec)?;
            assert_eq!(dec, raw_payload);
        }

        // 3. Compress+Crypt: unknown length MUST be explicitly refused before spooling
        let db_cc = s3_backend(&endpoint, "owned-mpu", &ak, &sk, &state_cc, true, true)?;
        let mut p_refuse = Pipe::start(db_cc.clone(), "cc-unknown.txt".into(), None, Publication::Create);
        let _ = p_refuse.push(b"should refuse unknown len compressed").await;
        assert!(p_refuse.finish(None).await.is_err());
        assert!(!srv_state.lock().unwrap().objects.contains_key("cc-unknown.txt.bin"));

        // 4. Compress+Crypt known length (compressible text)
        let comp_payload = b"CloudSync repeatable compressible log payload 2027-01-02\n".repeat(4000);
        let mut p4 = Pipe::start(db_cc.clone(), "cc-known.log".into(), Some(comp_payload.len() as u64), Publication::Create);
        p4.push(&comp_payload).await?;
        let (st4, _) = p4.finish(None).await?;
        assert_eq!(st4.size, comp_payload.len() as u64);
        let wire_sz = srv_state.lock().unwrap().objects["cc-known.log.bin"].1;
        assert!(wire_sz < comp_payload.len() as u64 / 4, "expected single-pass compression ratio, got {wire_sz}");

        // 5. Orphan metadata preserved and blocks fresh create
        db_cc.call(|s| s.put_bytes("orphan.txt.json", b"unrelated metadata")).await?;
        let mut p_orphan = Pipe::start(db_cc.clone(), "orphan.txt".into(), Some(5), Publication::Create);
        let _ = p_orphan.push(b"hello").await;
        assert!(p_orphan.finish(None).await.is_err());
        assert!(!srv_state.lock().unwrap().objects.contains_key("orphan.txt.bin"));

        // 6. Race / 412 conflict: wait until CreateMultipartUpload is active, then
        // inject competitor before commit -> CompleteMultipartUpload returns 412 ->
        // exact AbortMultipartUpload, original untouched.
        let mut p_race = Pipe::start(db_raw.clone(), "race.dat".into(), Some(10), Publication::Create);
        p_race.push(b"0123456789").await?;
        for _ in 0..100 {
            if !srv_state.lock().unwrap().uploads.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !srv_state.lock().unwrap().uploads.is_empty(),
            "expected CreateMultipartUpload to be active before injecting 412 race"
        );
        let existing_file = server_dir.path().join("competitor.obj");
        std::fs::write(&existing_file, b"competitor-bytes")?;
        srv_state.lock().unwrap().objects.insert(
            "race.dat".into(),
            (existing_file.clone(), 16, "\"competitor-etag\"".into()),
        );
        let aborts_before = srv_state.lock().unwrap().aborted_ids.len();
        assert!(p_race.finish(None).await.is_err());
        assert_eq!(srv_state.lock().unwrap().aborted_ids.len(), aborts_before + 1, "412 must trigger exact AbortMultipartUpload");
        assert_eq!(std::fs::read(&existing_file)?, b"competitor-bytes");

        // 7. Lost response (HTTP 503 on Complete) -> Unknown (HOLD), NEVER aborted, protected from startup sweep!
        srv_state.lock().unwrap().fault = S3Fault::Http503OnComplete;
        let aborts_before_503 = srv_state.lock().unwrap().aborted_ids.len();
        let mut p_unk = Pipe::start(db_raw.clone(), "unknown-503.dat".into(), Some(6), Publication::Create);
        p_unk.push(b"123456").await?;
        assert!(p_unk.finish(None).await.is_err());
        assert_eq!(
            srv_state.lock().unwrap().aborted_ids.len(),
            aborts_before_503,
            "Unknown 503 MUST NOT trigger AbortMultipartUpload"
        );
        {
            let auth = db_raw.3.mpu_authority.as_ref().unwrap().lock().unwrap();
            let active = auth.active_operations()?;
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].phase, cloudsync_workspace_state::multipart_authority::MpuPhase::Unknown);
            let uid = active[0].upload_id.as_deref().unwrap();
            assert!(auth.is_upload_id_protected(uid)?, "Unknown upload_id must be protected from startup sweep");
        }
        // Target stays held even after fault clears!
        srv_state.lock().unwrap().fault = S3Fault::None;
        let mut p_held = Pipe::start(db_raw.clone(), "unknown-503.dat".into(), Some(6), Publication::Create);
        let _ = p_held.push(b"123456").await;
        assert!(p_held.finish(None).await.is_err(), "Unknown target must remain held");

        srv_handle.abort();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "explicit owned 512 MiB S3 single-pass MPU qualification"]
    async fn out21_s3_512_mib_mixed_incompressible_and_compressible_single_pass_mpu() -> Result<()> {
        let server_dir = tempfile::tempdir()?;
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().canonicalize()?;
        let ak = format!("ak-{}", uuid::Uuid::new_v4().simple());
        let sk = format!("sk-{}", uuid::Uuid::new_v4().simple());
        let (endpoint, srv_state, srv_handle) =
            spawn_owned_loopback_s3(server_dir.path().to_path_buf(), "owned-512".into()).await?;

        let temp = std::env::temp_dir();
        let old_temp: std::collections::BTreeSet<_> = std::fs::read_dir(&temp)?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();

        let db = s3_backend(&endpoint, "owned-512", &ak, &sk, &state_path, true, true)?;
        assert!(
            db.3.native.as_ref().unwrap().qualify_conditional_multipart("").await,
            "owned loopback S3 must pass live Native conditional MPU qualification"
        );
        let n: u64 = 512 << 20;

        // Fixture 1: 512 MiB high-entropy incompressible (crypt + zstd -> entropy gate skips zstd, streams crypt-only!)
        srv_state.lock().unwrap().part_sizes.clear();
        let mut pipe = Pipe::start(db.clone(), "incomp-512.dat".into(), Some(n), Publication::Create);
        let mut xof = blake3::Hasher::new().update(b"out21-512mib-incompressible").finalize_xof();
        let mut want_b3 = blake3::Hasher::new();
        let mut buf = vec![0u8; BLOCK];
        for i in 0..(n / BLOCK as u64) {
            xof.fill(&mut buf);
            want_b3.update(&buf);
            pipe.push(&buf).await?;
            if i % 64 == 0 {
                for entry in std::fs::read_dir(&temp)? {
                    let entry = entry?;
                    if !old_temp.contains(&entry.file_name()) && entry.file_type()?.is_file() {
                        assert!(
                            entry.metadata()?.len() <= 1 << 20,
                            "unexpected full-size OS temp spool during 512 MiB incompressible S3 upload"
                        );
                    }
                }
            }
        }
        let want_hex = want_b3.finalize().to_hex().to_string();
        let (st, _) = pipe.finish(None).await?;
        assert_eq!(st.size, n);
        let incomp_parts = srv_state.lock().unwrap().part_sizes.clone();
        assert_eq!(incomp_parts.len(), 65, "512 MiB encrypted wire should be 65 parts (64 x 8 MiB + remainder)");
        assert!(incomp_parts[..64].iter().all(|&sz| sz == 8 << 20));
        let (incomp_path, incomp_wire_len, incomp_etag) = srv_state.lock().unwrap().objects["incomp-512.dat.bin"].clone();
        assert_eq!(incomp_wire_len, wps365_sdk::transform::RcloneCrypt::encrypted_size(n));
        // Independent decrypt + BLAKE3 verification
        {
            struct Sink(blake3::Hasher, u64);
            impl std::io::Write for Sink {
                fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                    self.0.update(b);
                    self.1 += b.len() as u64;
                    Ok(b.len())
                }
                fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
            }
            let crypt = wps365_sdk::transform::RcloneCrypt::new("owned-s3-mpu-fixture-pw", None)?;
            let mut sink = Sink(blake3::Hasher::new(), 0);
            crypt.decrypt(std::fs::File::open(&incomp_path)?, &mut sink)?;
            assert_eq!(sink.1, n);
            assert_eq!(sink.0.finalize().to_hex().as_str(), want_hex);
        }
        eprintln!(
            "OUT-21 512 MiB incompressible: logical={n} wire={incomp_wire_len} parts={} etag={incomp_etag} b3={want_hex}",
            incomp_parts.len()
        );

        // Fixture 2: 512 MiB compressible mixed (crypt + zstd -> single-pass CsCompHeader + zstd -> crypt!)
        srv_state.lock().unwrap().part_sizes.clear();
        let mut pipe2 = Pipe::start(db.clone(), "comp-512.log".into(), Some(n), Publication::Create);
        let mut want2_b3 = blake3::Hasher::new();
        let pattern = b"CloudSync OUT-21 512 MiB single-pass bounded multipart qualification record 2027-01-02\n";
        let mut block = Vec::with_capacity(BLOCK);
        while block.len() < BLOCK {
            let take = (BLOCK - block.len()).min(pattern.len());
            block.extend_from_slice(&pattern[..take]);
        }
        for i in 0..(n / BLOCK as u64) {
            want2_b3.update(&block);
            pipe2.push(&block).await?;
            if i % 64 == 0 {
                for entry in std::fs::read_dir(&temp)? {
                    let entry = entry?;
                    if !old_temp.contains(&entry.file_name()) && entry.file_type()?.is_file() {
                        assert!(
                            entry.metadata()?.len() <= 1 << 20,
                            "unexpected full-size OS temp spool during 512 MiB compressible S3 upload"
                        );
                    }
                }
            }
        }
        let want2_hex = want2_b3.finalize().to_hex().to_string();
        let (st2, _) = pipe2.finish(None).await?;
        assert_eq!(st2.size, n);
        let comp_parts = srv_state.lock().unwrap().part_sizes.clone();
        let (comp_path, comp_wire_len, comp_etag) = srv_state.lock().unwrap().objects["comp-512.log.bin"].clone();
        assert!(comp_wire_len < n / 100, "expected single-pass zstd compression on 512 MiB log, got {comp_wire_len}");
        // Independent decrypt + CsCompHeader + zstd decompress + BLAKE3 verification
        {
            let crypt = wps365_sdk::transform::RcloneCrypt::new("owned-s3-mpu-fixture-pw", None)?;
            let mut dec_cscomp = Vec::new();
            crypt.decrypt(std::fs::File::open(&comp_path)?, &mut dec_cscomp)?;
            let hdr = wps365_sdk::transform::CsCompHeader::parse(&dec_cscomp[..wps365_sdk::transform::CS_COMP_HEADER_SIZE])
                .context("missing CsCompHeader")?;
            assert_eq!(hdr.original_len, n);
            struct Sink(blake3::Hasher, u64);
            impl std::io::Write for Sink {
                fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                    self.0.update(b);
                    self.1 += b.len() as u64;
                    Ok(b.len())
                }
                fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
            }
            let mut sink = Sink(blake3::Hasher::new(), 0);
            wps365_sdk::transform::zstd_decompress(
                &dec_cscomp[wps365_sdk::transform::CS_COMP_HEADER_SIZE..],
                &mut sink,
            )?;
            assert_eq!(sink.1, n);
            assert_eq!(sink.0.finalize().to_hex().as_str(), want2_hex);
        }
        eprintln!(
            "OUT-21 512 MiB compressible: logical={n} wire={comp_wire_len} parts={} etag={comp_etag} b3={want2_hex}",
            comp_parts.len()
        );

        srv_handle.abort();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "explicit local rclone serve s3 qualification"]
    async fn out21_rclone_serve_s3_real_qualification_gate() -> Result<()> {
        let rclone = Path::new(r"D:\Users\azusa\cs-rclone-official-v1.76.1-x64-qualification-r1\rclone.exe");
        ensure!(rclone.is_file(), "official rclone.exe not present");
        let root_dir = tempfile::tempdir()?;
        let bucket_dir = root_dir.path().join("owned-rclone-bkt");
        std::fs::create_dir_all(&bucket_dir)?;
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().canonicalize()?;

        let probe_sock = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let port = probe_sock.local_addr()?.port();
        drop(probe_sock);
        let addr = format!("127.0.0.1:{port}");
        let ak = format!("rcloneak{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let sk = format!("rclonesk{}", uuid::Uuid::new_v4().simple());

        let mut child = std::process::Command::new(rclone)
            .args([
                "serve",
                "s3",
                root_dir.path().to_str().unwrap(),
                "--addr",
                &addr,
                "--auth-key",
                &format!("{ak},{sk}"),
                "--vfs-cache-mode",
                "off",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;

        // Wait for rclone serve s3 to listen
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(&addr).is_err() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                anyhow::bail!("rclone serve s3 did not start within 10s");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let endpoint = format!("http://{addr}");
        let db = s3_backend(&endpoint, "owned-rclone-bkt", &ak, &sk, &state_path, false, true)?;
        let qualified = db
            .3
            .native
            .as_ref()
            .unwrap()
            .qualify_conditional_multipart("")
            .await;
        eprintln!("OUT-21 official rclone v1.76.1 serve s3 live Native conditional MPU qualification = {qualified}");
        if qualified {
            let payload = b"official rclone s3 single-pass crypt".repeat(100);
            let mut pipe = Pipe::start(db.clone(), "rclone-test.txt".into(), Some(payload.len() as u64), Publication::Create);
            pipe.push(&payload).await?;
            let (st, _) = pipe.finish(None).await?;
            assert_eq!(st.size, payload.len() as u64);
        } else {
            // Unqualified backend MUST be held (never silently fall back to full-file spool!).
            let mut pipe = Pipe::start(db.clone(), "rclone-held.txt".into(), Some(10), Publication::Create);
            let _ = pipe.push(b"0123456789").await;
            assert!(
                pipe.finish(None).await.is_err(),
                "unqualified rclone serve s3 MUST be held on preprocessed single-pass S3 route"
            );
        }
        let _ = child.kill();
        let _ = child.wait();
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DavMoveFault {
        None,
        Status503BeforeMove,
        Status503AfterMove,
    }

    struct LoopbackDavState {
        root: std::path::PathBuf,
        puts: std::sync::Mutex<Vec<(String, Option<u64>, Option<String>)>>,
        moves: std::sync::Mutex<Vec<(String, String, Option<String>)>>,
        deletes: std::sync::Mutex<Vec<String>>,
        move_fault: std::sync::Mutex<DavMoveFault>,
    }

    impl LoopbackDavState {
        fn resolve(&self, uri_path: &str) -> std::path::PathBuf {
            let trimmed = uri_path.trim_start_matches('/');
            let mut p = self.root.clone();
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                p.push(seg);
            }
            p
        }
    }

    async fn spawn_loopback_webdav(root: std::path::PathBuf) -> (String, Arc<LoopbackDavState>, tokio::task::JoinHandle<()>) {
        use axum::{
            body::Body,
            extract::Request,
            http::{header, StatusCode},
            response::{IntoResponse, Response},
            Router,
        };
        use futures_util::StreamExt;
        let state = Arc::new(LoopbackDavState {
            root,
            puts: Default::default(),
            moves: Default::default(),
            deletes: Default::default(),
            move_fault: std::sync::Mutex::new(DavMoveFault::None),
        });
        let st = state.clone();
        let app = Router::new().fallback(move |req: Request| {
            let st = st.clone();
            async move {
                let method = req.method().as_str().to_owned();
                let path = req.uri().path().to_owned();
                let fs_path = st.resolve(&path);
                match method.as_str() {
                    "PUT" => {
                        let cl = req
                            .headers()
                            .get(header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok());
                        let inm = req
                            .headers()
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        st.puts.lock().unwrap().push((path.clone(), cl, inm.clone()));
                        if inm.as_deref() == Some("*") && fs_path.exists() {
                            return StatusCode::PRECONDITION_FAILED.into_response();
                        }
                        if let Some(parent) = fs_path.parent() {
                            let _ = tokio::fs::create_dir_all(parent).await;
                        }
                        let mut file = match tokio::fs::File::create(&fs_path).await {
                            Ok(f) => f,
                            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        };
                        let mut body_stream = req.into_body().into_data_stream();
                        while let Some(chunk) = body_stream.next().await {
                            match chunk {
                                Ok(bytes) => {
                                    if file.write_all(&bytes).await.is_err() {
                                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                                    }
                                }
                                Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                            }
                        }
                        let _ = file.flush().await;
                        (StatusCode::CREATED, [(header::ETAG, "\"dav-etag-v1\"")]).into_response()
                    }
                    "GET" | "HEAD" => {
                        let Ok(meta) = tokio::fs::metadata(&fs_path).await else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        if !meta.is_file() {
                            return StatusCode::METHOD_NOT_ALLOWED.into_response();
                        }
                        let len = meta.len();
                        let etag = format!("\"len-{len}\"");
                        if method == "HEAD" {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, len)
                                .header(header::ETAG, etag)
                                .header(header::LAST_MODIFIED, "Sat, 02 Jan 2027 12:00:00 GMT")
                                .body(Body::empty())
                                .unwrap();
                        }
                        let Ok(file) = tokio::fs::File::open(&fs_path).await else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        let range_hdr = req
                            .headers()
                            .get(header::RANGE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if let Some(r) = range_hdr.and_then(|s| s.strip_prefix("bytes=").map(str::to_owned)) {
                            if let Some((a, b)) = r.split_once('-') {
                                if let Ok(start) = a.parse::<u64>() {
                                    let end = if b.is_empty() { len.saturating_sub(1) } else { b.parse::<u64>().unwrap_or(len.saturating_sub(1)).min(len.saturating_sub(1)) };
                                    if start <= end && start < len {
                                        use tokio::io::AsyncSeekExt;
                                        let mut file = file;
                                        let _ = file.seek(std::io::SeekFrom::Start(start)).await;
                                        let take_len = end - start + 1;
                                        let stream = ReaderStream::with_capacity(file.take(take_len), BLOCK);
                                        return Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(header::CONTENT_LENGTH, take_len)
                                            .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"))
                                            .header(header::ETAG, etag)
                                            .body(Body::from_stream(stream))
                                            .unwrap();
                                    }
                                }
                            }
                        }
                        let stream = ReaderStream::with_capacity(file, BLOCK);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, len)
                            .header(header::ETAG, etag)
                            .header(header::LAST_MODIFIED, "Sat, 02 Jan 2027 12:00:00 GMT")
                            .body(Body::from_stream(stream))
                            .unwrap()
                    }
                    "MKCOL" => {
                        let _ = tokio::fs::create_dir_all(&fs_path).await;
                        StatusCode::CREATED.into_response()
                    }
                    "DELETE" => {
                        st.deletes.lock().unwrap().push(path.clone());
                        let _ = tokio::fs::remove_file(&fs_path).await;
                        StatusCode::NO_CONTENT.into_response()
                    }
                    "MOVE" => {
                        let dest_hdr = req
                            .headers()
                            .get("Destination")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let overwrite = req
                            .headers()
                            .get("Overwrite")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let dest_path = reqwest013::Url::parse(&dest_hdr)
                            .map(|u| u.path().to_owned())
                            .unwrap_or(dest_hdr);
                        st.moves.lock().unwrap().push((path.clone(), dest_path.clone(), overwrite.clone()));
                        let fault = *st.move_fault.lock().unwrap();
                        if fault == DavMoveFault::Status503BeforeMove {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        let dst_fs = st.resolve(&dest_path);
                        if overwrite.as_deref() == Some("F") && dst_fs.exists() {
                            return StatusCode::PRECONDITION_FAILED.into_response();
                        }
                        if !fs_path.exists() {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        if let Some(parent) = dst_fs.parent() {
                            let _ = tokio::fs::create_dir_all(parent).await;
                        }
                        if tokio::fs::rename(&fs_path, &dst_fs).await.is_err() {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        if fault == DavMoveFault::Status503AfterMove {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        StatusCode::CREATED.into_response()
                    }
                    "PROPFIND" => {
                        let depth = req
                            .headers()
                            .get("Depth")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("0")
                            .to_owned();
                        let Ok(meta) = tokio::fs::metadata(&fs_path).await else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
                        let push_entry = |xml: &mut String, href: &str, is_dir: bool, len: u64| {
                            xml.push_str("<D:response><D:href>");
                            xml.push_str(href);
                            xml.push_str("</D:href><D:propstat><D:prop>");
                            if is_dir {
                                xml.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
                                xml.push_str("<D:getlastmodified>Sat, 02 Jan 2027 12:00:00 GMT</D:getlastmodified>");
                            } else {
                                xml.push_str("<D:resourcetype/>");
                                xml.push_str(&format!("<D:getcontentlength>{len}</D:getcontentlength>"));
                                xml.push_str(&format!("<D:getetag>\"len-{len}\"</D:getetag>"));
                                xml.push_str("<D:getlastmodified>Sat, 02 Jan 2027 12:00:00 GMT</D:getlastmodified>");
                            }
                            xml.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
                        };
                        push_entry(&mut xml, &path, meta.is_dir(), meta.len());
                        if meta.is_dir() && depth != "0" {
                            if let Ok(mut rd) = tokio::fs::read_dir(&fs_path).await {
                                while let Ok(Some(entry)) = rd.next_entry().await {
                                    if let Ok(em) = entry.metadata().await {
                                        let name = entry.file_name().to_string_lossy().into_owned();
                                        let child_href = if path.ends_with('/') {
                                            format!("{path}{name}")
                                        } else {
                                            format!("{path}/{name}")
                                        };
                                        push_entry(&mut xml, &child_href, em.is_dir(), em.len());
                                    }
                                }
                            }
                        }
                        xml.push_str("</D:multistatus>");
                        Response::builder()
                            .status(StatusCode::MULTI_STATUS)
                            .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
                            .body(Body::from(xml))
                            .unwrap()
                    }
                    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state, handle)
    }

    fn webdav_service(endpoint: &str, state_dir: &Path, encrypt: bool, compress: bool) -> Backend {
        let mut options = BTreeMap::from([
            ("endpoint".into(), endpoint.to_owned()),
            ("root".into(), "/".into()),
        ]);
        if compress {
            options.insert("transform_compress".into(), "zstd".into());
        }
        if encrypt {
            options.insert("transform_encrypt".into(), "true".into());
            options.insert("transform_crypt_password".into(), "owned-serve-webdav-crypt-fixture".into());
        }
        let config = cloudsync_store::remote_store::Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "webdav".into(),
            options,
            credentials: BTreeMap::new(),
        };
        let store = cloudsync_store::remote_store::OpenStore::open(&config).unwrap();
        let preprocess = super::super::preprocess::Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
        let webdav_ingress = Some(
            super::super::webdav_ingress_journal::WebdavMoveJournal::open(state_dir, "owned-webdav-test-ns").unwrap(),
        );
        Backend(
            Arc::new(store),
            String::new(),
            false,
            Arc::new(Transfers {
                native: None,
                upload_mode: super::super::UploadMode::Auto,
                mode: DownloadMode::Proxy,
                ttl: Duration::from_secs(60),
                slots: Arc::new(Semaphore::new(4)),
                writer: Default::default(),
                buffers: Arc::new(Semaphore::new(64)),
                parts: super::super::parts::Journal::open(state_dir.to_owned(), 64, 1 << 30).unwrap(),
                #[cfg(windows)]
                raw_ingress: None,
                mpu_authority: None,
                webdav_ingress,
                preprocess: Arc::new(preprocess),
            }),
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn webdav_fresh_crypt_ingress_single_pass_no_spool_and_fault_holds() -> Result<()> {
        let dav_dir = tempfile::tempdir()?;
        let state_dir = tempfile::tempdir()?;
        let dav_root = dav_dir.path().canonicalize()?;
        let state_root = state_dir.path().canonicalize()?;
        let (endpoint, dav, server) = spawn_loopback_webdav(dav_root.clone()).await;
        let db = webdav_service(&endpoint, &state_root, true, false);

        // Capability matrix checks: known-length crypt ok; unknown-length crypt & compress HOLD.
        let caps = db.0.upload_capabilities();
        assert_eq!(caps.provider, "webdav");
        assert!(caps.reusable_source_no_spool && caps.one_shot_known_length_crypt_only && !caps.one_shot_unknown_length_compress);
        assert!(caps.can_stream_one_shot_crypt(Some(1024)).is_ok());
        assert!(caps.can_stream_one_shot_crypt(None).is_err());
        assert!(caps.can_stream_one_shot_compress(None).is_err());
        assert!(check_conditional_publish_capability(db.0.as_ref(), &Publication::Create).is_ok());
        assert!(check_conditional_publish_capability(db.0.as_ref(), &Publication::Conditional(Arc::new(|_| true))).is_err());

        // 1. Positive known-length crypt-only fresh create (2 MiB, zero local temp spool).
        let payload_len: u64 = 2 * 1024 * 1024;
        let mut payload = vec![0u8; payload_len as usize];
        blake3::Hasher::new().update(b"webdav-owned-2mib").finalize_xof().fill(&mut payload);
        let want_b3 = blake3::hash(&payload).to_hex().to_string();
        let expected_wire = wps365_sdk::transform::RcloneCrypt::encrypted_size(payload_len);

        let mut pipe = Pipe::start(db.clone(), "doc.bin".into(), Some(payload_len), Publication::Create)
            .with_s3_checksum(false);
        for chunk in payload.chunks(BLOCK) {
            if pipe.push(chunk).await.is_err() {
                break;
            }
        }
        let (stat, digest) = pipe.finish(None).await?;
        assert_eq!(stat.size, payload_len);
        assert_eq!(digest.as_deref(), Some(want_b3.as_str()));

        // Verify wire PUT had exact Content-Length + If-None-Match: * and MOVE had Overwrite: F.
        {
            let puts = dav.puts.lock().unwrap();
            assert_eq!(puts.len(), 1);
            assert!(puts[0].0.contains(".cloudsync-upload-"));
            assert_eq!(puts[0].1, Some(expected_wire));
            assert_eq!(puts[0].2.as_deref(), Some("*"));
            let moves = dav.moves.lock().unwrap();
            assert_eq!(moves.len(), 1);
            assert_eq!(moves[0].1, "/doc.bin.bin");
            assert_eq!(moves[0].2.as_deref(), Some("F"));
        }
        // Verify durable receipt committed in state.db and independent decryption matches.
        let conn = cloudsync_workspace_state::open_existing(&state_root)?;
        let (phase, lsz, wsz): (String, i64, i64) = conn.query_row(
            "SELECT phase, logical_size, wire_size FROM serve_webdav_move_v1 WHERE target=?1",
            ["doc.bin.bin"],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!((phase.as_str(), lsz as u64, wsz as u64), ("committed", payload_len, expected_wire));
        let wire_bytes = std::fs::read(dav_root.join("doc.bin.bin"))?;
        let crypt = wps365_sdk::transform::RcloneCrypt::new("owned-serve-webdav-crypt-fixture", None)?;
        let mut decoded = Vec::new();
        crypt.decrypt(wire_bytes.as_slice(), &mut decoded)?;
        assert_eq!(blake3::hash(&decoded).to_hex().as_str(), want_b3);

        // 2. Uncommitted / short body -> no MOVE, target absent.
        let moves_before = dav.moves.lock().unwrap().len();
        let mut short_pipe = Pipe::start(db.clone(), "aborted.bin".into(), Some(1024), Publication::Create);
        short_pipe.push(&[0x55; 128]).await?;
        assert!(short_pipe.finish(None).await.is_err());
        assert_eq!(dav.moves.lock().unwrap().len(), moves_before);
        assert!(!dav_root.join("aborted.bin.bin").exists());

        // 3. Conditional conflict: existing target is never overwritten on Create.
        let mut foreign = Vec::new();
        crypt.encrypt(b"foreign-owner-data".as_slice(), &mut foreign)?;
        std::fs::write(dav_root.join("conflict.bin.bin"), &foreign)?;
        let mut conflict_pipe = Pipe::start(db.clone(), "conflict.bin".into(), Some(16), Publication::Create);
        let _ = conflict_pipe.push(b"0123456789abcdef").await;
        assert!(conflict_pipe.finish(None).await.is_err());
        assert_eq!(std::fs::read(dav_root.join("conflict.bin.bin"))?, foreign);

        // 4. Unknown MOVE outcome (503) -> durable row stays `armed`, stage is NOT deleted,
        // and subsequent retry to same target is HELD before any new PUT or MOVE.
        *dav.move_fault.lock().unwrap() = DavMoveFault::Status503BeforeMove;
        let mut unknown_pipe = Pipe::start(db.clone(), "uncertain.bin".into(), Some(32), Publication::Create);
        unknown_pipe.push(&[0xAB; 32]).await?;
        assert!(unknown_pipe.finish(None).await.is_err());
        let armed_phase: String = conn.query_row(
            "SELECT phase FROM serve_webdav_move_v1 WHERE target=?1",
            ["uncertain.bin.bin"],
            |r| r.get(0),
        )?;
        assert_eq!(armed_phase, "armed");
        assert!(dav.deletes.lock().unwrap().is_empty(), "unknown MOVE must NEVER blindly delete stage");
        // Subsequent upload to same target must HOLD before any new PUT or MOVE.
        *dav.move_fault.lock().unwrap() = DavMoveFault::None;
        let puts_before_hold = dav.puts.lock().unwrap().len();
        let moves_before_hold = dav.moves.lock().unwrap().len();
        let mut retry_pipe = Pipe::start(db.clone(), "uncertain.bin".into(), Some(32), Publication::Create);
        let _ = retry_pipe.push(&[0xCD; 32]).await;
        assert!(retry_pipe.finish(None).await.is_err());
        assert_eq!(dav.puts.lock().unwrap().len(), puts_before_hold, "HOLD must block blind retry PUT");
        assert_eq!(dav.moves.lock().unwrap().len(), moves_before_hold, "HOLD must block blind retry MOVE");

        server.abort();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "explicit owned 512 MiB WebDAV no-spool profile"]
    async fn webdav_fresh_crypt_ingress_512_mib_no_local_spool() -> Result<()> {
        use std::io::Write;
        let dav_dir = tempfile::tempdir()?;
        let state_dir = tempfile::tempdir()?;
        let dav_root = dav_dir.path().canonicalize()?;
        let state_root = state_dir.path().canonicalize()?;
        let (endpoint, dav, server) = spawn_loopback_webdav(dav_root.clone()).await;
        let db = webdav_service(&endpoint, &state_root, true, false);
        let temp = std::env::temp_dir();
        let old_temp = std::fs::read_dir(&temp)?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect::<std::collections::BTreeSet<_>>();

        let n: u64 = 512 << 20;
        let expected_wire = wps365_sdk::transform::RcloneCrypt::encrypted_size(n);
        let mut pipe = Pipe::start(db.clone(), "large512.bin".into(), Some(n), Publication::Create)
            .with_s3_checksum(false);
        let mut seed = blake3::Hasher::new();
        seed.update(b"owned webdav crypt one-shot 512 MiB");
        let mut stream = seed.finalize_xof();
        let mut buffer = vec![0u8; BLOCK];
        let mut want = blake3::Hasher::new();
        let mut samples = 0usize;
        for i in 0..n / BLOCK as u64 {
            stream.fill(&mut buffer);
            want.update(&buffer);
            pipe.push(&buffer).await?;
            if i % 32 == 0 || i + 1 == n / BLOCK as u64 {
                assert!(!dav_root.join("large512.bin.bin").exists(), "final visible before commit");
                for entry in std::fs::read_dir(&temp)? {
                    let entry = entry?;
                    if !old_temp.contains(&entry.file_name()) && entry.file_type()?.is_file() {
                        assert!(
                            entry.metadata()?.len() <= 1 << 20,
                            "unexpected full-size OS temp spool during WebDAV 512 MiB crypt upload"
                        );
                    }
                }
                samples += 1;
            }
        }
        let want_b3 = want.finalize().to_hex().to_string();
        let (stat, digest) = pipe.finish(None).await?;
        assert_eq!(stat.size, n);
        assert_eq!(digest.as_deref(), Some(want_b3.as_str()));
        assert!(samples >= 64);

        {
            let puts = dav.puts.lock().unwrap();
            assert_eq!(puts.len(), 1);
            assert_eq!(puts[0].1, Some(expected_wire));
            assert_eq!(puts[0].2.as_deref(), Some("*"));
            let moves = dav.moves.lock().unwrap();
            assert_eq!(moves.len(), 1);
            assert_eq!(moves[0].1, "/large512.bin.bin");
            assert_eq!(moves[0].2.as_deref(), Some("F"));
        }
        assert_eq!(std::fs::read_dir(&dav_root)?.count(), 1);
        let final_path = dav_root.join("large512.bin.bin");
        let file = std::fs::File::open(&final_path)?;
        assert_eq!(file.metadata()?.len(), expected_wire);
        struct DigestSink(blake3::Hasher, u64);
        impl Write for DigestSink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.update(b);
                self.1 += b.len() as u64;
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let crypt = wps365_sdk::transform::RcloneCrypt::new("owned-serve-webdav-crypt-fixture", None)?;
        let mut sink = DigestSink(blake3::Hasher::new(), 0);
        let plain = crypt.decrypt(cloudsync_transfer_io::file::input(&file)?, &mut sink)?;
        assert_eq!(plain, n);
        assert_eq!(sink.1, n);
        assert_eq!(sink.0.finalize().to_hex().as_str(), want_b3);

        let conn = cloudsync_workspace_state::open_existing(&state_root)?;
        let (phase, lsz, wsz): (String, i64, i64) = conn.query_row(
            "SELECT phase, logical_size, wire_size FROM serve_webdav_move_v1 WHERE target=?1",
            ["large512.bin.bin"],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!((phase.as_str(), lsz as u64, wsz as u64), ("committed", n, expected_wire));
        eprintln!(
            "webdav crypt ingress 512 MiB logical={n} wire={expected_wire} samples={samples} b3={want_b3} extra_temp_copies=0"
        );
        server.abort();
        Ok(())
    }
}
