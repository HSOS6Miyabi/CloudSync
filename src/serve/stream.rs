//! Bounded handoff between HTTP body readers and storage writers. EOF alone
//! never authorizes publication: the producer must explicitly commit.
use super::{backend::*, native::Native, DownloadMode};
use crate::remote_store::{local_path, Stat, Store};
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
    pub raw_ingress: Option<Arc<crate::local_ingress_journal::RawJournal>>,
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
    remote: Option<crate::remote_store::StorageLock>,
    writer: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl PublicationLease {
    fn release(&mut self) -> Option<tokio::task::JoinHandle<Result<()>>> {
        let lock = self.remote.take()?;
        let writer = self.writer.take();
        Some(crate::transfer::dispatch::spawn(move || {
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
            crate::transfer::dispatch::spawn(move || {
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
    pub async fn verify_target(&self, p: String, new: bool) -> Result<()> {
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
            Ok(())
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
    db.verify_target(p.clone(), new).await?;
    let pp_preflight=db.3.preprocess.clone();
    let raw_target=p.clone();
    let raw_route=db.call(move|store|{
        let raw=pp_preflight.raw_upload_route(store,&raw_target)?;
        if raw{if let Some((parent,_))=raw_target.rsplit_once('/'){store.mkdir(parent)?;}}
        Ok(raw)
    }).await?;
    #[cfg(windows)]
    if !raw_route && new {
        // The fresh local crypt-only recipe requires no logical replay. Feed
        // the one-shot body to the common rclone codec and into the exact
        // durable final inode; hold no publication mutex during body I/O.
        let pp=db.3.preprocess.clone();
        let logical=p.clone();
        let target=db.call(move|s|pp.local_fresh_crypt_ingress_target(s,&logical)).await?;
        if let Some(target)=target{
            return write_fresh_local_crypt(db,p,target,rx,commit,len,rule).await;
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
    if !raw_route {
        let (std_file, tmp_path) = tempfile::NamedTempFile::new()?.into_parts();
        let mut file = cloudsync_transfer_io::file::StageWriter::new(std_file)?;
        let mut buf = vec![0u8; BLOCK];
        let mut received = 0u64;
        loop {
            let n = rx.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            received = received
                .checked_add(n as u64)
                .context("upload size overflow")?;
            ensure!(len.is_none_or(|v| received <= v), "excess upload data");
            file.write_all(&buf[..n]).await?;
        }
        ensure!(len.is_none_or(|v| received == v), "incomplete upload");
        commit.await?;
        file.finish()?;
        let pp = db.3.preprocess.clone();
        return db
            .write(move |s| {
                rule.check_with_preprocess(s, &p, &pp)?;
                pp.write_logical_file(s, &p, &tmp_path)?;
                pp.stat_logical(s, &p)?.context("published file missing")
            })
            .await;
    }
    let store = db.0.as_ref().clone();
    let name = format!(".cloudsync-upload-{}", uuid::Uuid::new_v4().simple());
    let tmp = p
        .rsplit_once('/')
        .map_or_else(|| name.clone(), |(dir, _)| format!("{dir}/{name}"));
    match store {
        Store::Local(root) => {
            #[cfg(windows)]
            if new {
                let begin_path=p.clone();
                let journal=db.3.raw_ingress.clone().context("qualified durable Local create unavailable")?;
                let mut stage=db.call(move|s|{
                    let Store::Local(root)=s else{anyhow::bail!("local ingress provider changed")};
                    crate::local_ingress::LocalIngress::begin(root,&begin_path,journal)
                }).await?;
                let mut buf=vec![0u8;BLOCK];
                loop{let n=rx.read(&mut buf).await?;if n==0{break}stage.append(&buf[..n],len).await?;}
                commit.await?;
                // Consume exact ingress stage readback outside global publish lock.
                let stage=db.call(move |_|stage.seal(len)).await?;
                let pp=db.3.preprocess.clone();
                return db.write(move|s|{
                    ensure!(pp.raw_upload_route(s,&p)?,DestinationChanged);
                    rule.check_with_preprocess(s,&p,&pp)?;
                    let Store::Local(root)=s else{anyhow::bail!("local ingress provider changed")};
                    stage.publish_new(root,&p)
                }).await;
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
                    crate::model::sync_dir(target.parent().unwrap())?;
                    s.stat(&p)?.context("published file missing")
                })
                .await;
        }
        Store::Remote {
            multipart: Some(_),
            op,
            ..
        } => {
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
                        let input = crate::transfer::dispatch::Input(rx);
                        crate::transfer::dispatch::spawn(move || s.serve_write_stream(&dst, input))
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
    let encoder = crate::transfer::dispatch::spawn(move || {
        let mut source = CryptIngressInput {
            reader: crate::transfer::dispatch::Input(rx),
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

#[cfg(windows)]
async fn write_fresh_local_crypt(db:Backend,p:String,target:String,rx:DuplexStream,commit:oneshot::Receiver<()>,len:Option<u64>,rule:Publication)->Result<Stat>{
    ensure!(rule.new_only(),"only a fresh crypt create may use this route");
    let journal=db.3.raw_ingress.clone().context("qualified durable Local crypt ingress unavailable")?;
    let physical=target.clone();
    let stage=db.call(move|s|{
        let Store::Local(root)=s else{anyhow::bail!("crypt ingress provider changed")};
        if let Some((parent,_))=physical.rsplit_once('/'){s.mkdir(parent)?;}
        crate::local_ingress::LocalIngress::begin(root,&physical,journal)
    }).await?;
    let pp=db.3.preprocess.clone();
    let (stage,received,wire_len)=crate::transfer::dispatch::spawn(move||{
        let mut stage=stage;
        let mut source=CryptIngressInput{reader:crate::transfer::dispatch::Input(rx),expected:len,received:0};
        let wire_len=stage.append_encoded(|out|pp.encode_fresh_crypt_ingress(&mut source,out))?;
        ensure!(len.is_none_or(|v|v==source.received),"incomplete upload");
        let blocks=source.received.div_ceil(wps365_sdk::transform::CRYPT_BLOCK_DATA_SIZE as u64);
        let expected=blocks.checked_mul(wps365_sdk::transform::CRYPT_BLOCK_OVERHEAD as u64)
            .and_then(|overhead|overhead.checked_add(source.received))
            .and_then(|size|size.checked_add(wps365_sdk::transform::CRYPT_HEADER_SIZE as u64)).context("encrypted extent overflow")?;
        ensure!(wire_len==expected,"encrypted ingress extent differs");
        Ok::<_,anyhow::Error>((stage,source.received,wire_len))
    }).await??;
    // EOF and even a complete encoded stage alone never authorize publication.
    commit.await?;
    let stage=db.call(move |_|stage.seal(Some(wire_len))).await?;
    let pp=db.3.preprocess.clone();
    db.write(move|s|{
        rule.check_with_preprocess(s,&p,&pp)?;
        ensure!(pp.local_fresh_crypt_ingress_target(s,&p)?.as_deref()==Some(target.as_str()),DestinationChanged);
        let Store::Local(root)=s else{anyhow::bail!("crypt ingress provider changed")};
        let stored=stage.publish_new(root,&target)?;
        ensure!(stored.size==wire_len,"published encrypted extent differs");
        pp.verify_fresh_crypt_mapping(s,&p,&target,wire_len)?;
        let logical=pp.stat_logical(s,&p)?.context("published crypt file missing")?;
        ensure!(logical.file&&logical.size==received,"published crypt logical extent differs");
        Ok(logical)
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

    fn service(root: &Path, state: &Path, compress: bool) -> Backend {
        service_with_recipe(root,state,compress,false)
    }
    fn service_with_recipe(root: &Path, state: &Path, compress: bool, encrypt: bool) -> Backend {
        let mut options = BTreeMap::from([("root".into(), root.to_str().unwrap().into())]);
        if compress { options.insert("transform_compress".into(), "zstd".into()); }
        if encrypt {
            options.insert("transform_encrypt".into(), "true".into());
            options.insert("transform_crypt_password".into(), "owned-serve-crypt-fixture".into());
        }
        let config = crate::remote_store::Config {
            processor_family: crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options,
            credentials: BTreeMap::new(),
        };
        let store = crate::remote_store::OpenStore::open(&config).unwrap();
        let preprocess = super::super::preprocess::Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
        #[cfg(windows)]
        let raw_ingress = {
            let Store::Local(root) = &store else { unreachable!() };
            Some(crate::local_ingress_journal::RawJournal::open(state, root, "", &crate::model::digest(b"fault-test")).unwrap())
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
            webdav_ingress: None,
            preprocess: Arc::new(preprocess),
        }))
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
        let mut pipe=Pipe::start(db.clone(),name,Some((BLOCK*4) as u64),Publication::Create);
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
        use std::io::Write;
        let base=tempfile::tempdir()?;let base=base.path().canonicalize()?;
        let root=base.join("root");let state=base.join("state");
        std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;
        let db=service_with_recipe(&root,&state,false,true);
        let temp=std::env::temp_dir();
        let old_temp=std::fs::read_dir(&temp)?.filter_map(|e|e.ok().map(|e|e.file_name())).collect::<std::collections::BTreeSet<_>>();
        let n=512u64<<20;let logical="fresh.binless".to_owned();let physical=root.join("fresh.binless.bin");
        let mut pipe=Pipe::start(db.clone(),logical.clone(),Some(n),Publication::Create).with_s3_checksum(false);
        let mut seed=blake3::Hasher::new();seed.update(b"owned crypt one-shot 512 MiB");let mut stream=seed.finalize_xof();
        let mut buffer=vec![0u8;BLOCK];let mut want=blake3::Hasher::new();let mut peak=0u64;let mut samples=0usize;
        let mut admitted_native=None;
        for i in 0..n/BLOCK as u64{
            stream.fill(&mut buffer);want.update(&buffer);pipe.push(&buffer).await?;
            if i==n/(2*BLOCK as u64){
                let connection=cloudsync_workspace_state::open_existing(&state)?;
                let admitted:String=connection.query_row("SELECT native FROM local_ingress_intent WHERE target=?1 AND phase=1",["fresh.binless.bin"],|row|row.get(0))?;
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
        assert!(peak>n/2&&samples>=100);assert_eq!(std::fs::read_dir(&root)?.count(),1);
        let physical_path=physical.clone();let want_copy=want.clone();
        let (wire,native)=db.call(move |_|{
            struct DigestSink(blake3::Hasher,u64);
            impl Write for DigestSink{fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.0.update(b);self.1+=b.len() as u64;Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
            let file=std::fs::File::open(&physical_path)?;
            let size=file.metadata()?.len();let native=crate::remote_store::direct_local_file_id(&file)?;
            let crypt=wps365_sdk::transform::RcloneCrypt::new("owned-serve-crypt-fixture",None)?;
            let mut sink=DigestSink(blake3::Hasher::new(),0);
            let plain=crypt.decrypt(cloudsync_transfer_io::file::input(&file)?,&mut sink)?;
            assert_eq!(plain,n);assert_eq!(sink.1,n);assert_eq!(sink.0.finalize().to_hex().as_str(),want_copy);
            assert_eq!(size,wps365_sdk::transform::RcloneCrypt::encrypted_size(n));
            Ok((size,native))
        }).await?;
        let connection=cloudsync_workspace_state::open_existing(&state)?;
        let (recorded,extent,phase):(String,u64,i64)=connection.query_row("SELECT native,len,phase FROM local_ingress_intent WHERE target=?1",["fresh.binless.bin"],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
        assert_eq!(admitted_native.as_deref(),Some(native.as_str()));
        assert_eq!((recorded,extent,phase),(native,wire,4));
        eprintln!("crypt ingress logical={n} wire={wire} samples={samples} peak_stage_logical_bytes={peak} final_native_receipt=true");
        Ok(())
    }
    /// An upload to a service with a local folder: the error is reported, the old
    /// file stays, no unfinished file is listed, and the next attempt works.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_disk_fault_during_an_upload_keeps_the_old_file_and_a_retry_succeeds() {
        let text = |seed: u8| blake3::Hasher::new().update(&[seed]).finalize_xof();
        let text = |seed| { let mut bytes = vec![0u8; 300_000]; text(seed).fill(&mut bytes); bytes };
        let (old, new) = (text(1), text(2));
        for compress in [false, true] {
            for existing in [true, false] {
                for fault in [Fault::Full(0), Fault::Full(40_000), Fault::NoProgress, Fault::Sync] {
                    let what = format!("compress={compress} existing={existing} {fault:?}");
                    let (root, state) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
                    let db = service(root.path(), &state.path().canonicalize().unwrap(), compress);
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
        let config = crate::remote_store::Config {
            processor_family: crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "webdav".into(),
            options,
            credentials: BTreeMap::new(),
        };
        let store = crate::remote_store::OpenStore::open(&config).unwrap();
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
