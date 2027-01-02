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
        ensure!(valid, "upload integrity check failed");
        let stat = result?;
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
        let mut options = BTreeMap::from([("root".into(), root.to_str().unwrap().into())]);
        if compress { options.insert("transform_compress".into(), "zstd".into()); }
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
            preprocess: Arc::new(preprocess),
        }))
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
}
