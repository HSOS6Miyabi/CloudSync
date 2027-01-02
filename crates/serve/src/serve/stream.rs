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
                let begin_path=p.clone();
                let journal=db.3.raw_ingress.clone().context("qualified durable Local create unavailable")?;
                let mut stage=db.call(move|s|{
                    let Store::Local(root)=s else{anyhow::bail!("local ingress provider changed")};
                    cloudsync_engine::local_ingress::LocalIngress::begin(root,&begin_path,journal)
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

/// A counted one-shot input. The HTTP Pipe already checks its own checksum
/// contract; do not calculate a second logical digest here. The shared native
/// stage measures the wire digest and performs its independent disk readback.
#[cfg(windows)]
struct CryptIngressInput<R>{reader:R,expected:Option<u64>,received:u64}
#[cfg(windows)]
impl<R:std::io::Read> std::io::Read for CryptIngressInput<R>{
    fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
        let n=self.reader.read(b)?;
        self.received=self.received.checked_add(n as u64).ok_or_else(||std::io::Error::other("upload extent overflow"))?;
        if self.expected.is_some_and(|v|self.received>v){return Err(std::io::Error::other("excess upload data"))}
        Ok(n)
    }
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
        let mut options = BTreeMap::from([("root".into(), root.to_str().unwrap().into())]);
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
}
