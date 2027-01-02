//! Dormant ordinary Direct S3 exact-object conditional reader, independent of
//! managed-preview namespace. No production owner or caller is installed.
//! Existing authenticated Operator signs; no credential/config extraction.
//! Each range is capped, sent once, and independently checked at raw transport.
use super::*;
use crate::direct_reverse_plan::{ContentVersion, ItemScope, RemoteVersion, RemoteVersionProof};
use axum::http::{self, header};
use futures_util::StreamExt;
use opendal::raw::oio::ReadStream;
use opendal::{Buffer, HttpBody, HttpTransport, HttpTransporter, OperationContext};
use opendal_http_transport_reqwest::ReqwestTransport;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
const CHUNK: u64 = 1024 * 1024;
const MAX_PARTS: u64 = 16384; // explicit 16GiB cap for this initial adapter

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct S3DirectReadGrant {
    pub(crate) scope: ItemScope,
    pub(crate) operator_name: String,
    pub(crate) operator_root: String,
    pub(crate) logical_path: String,
    // From exact trusted already-open session, includes bucket/root addressing.
    // It is not accepted from request parameters or inferred from credentials.
    pub(crate) canonical_base: reqwest013::Url,
    pub(crate) etag: String,
    pub(crate) version_id: Option<String>,
    pub(crate) bytes: u64,
}
impl S3DirectReadGrant {
    fn valid(&self, op: &Operator) -> bool {
        let b = &self.canonical_base;
        let p = b.path();
        let info = op.info();
        let cap = info.capability();
        #[cfg(test)]
        let scheme = b.scheme() == "https"
            || (b.scheme() == "http" && b.host_str() == Some("127.0.0.1") && b.port().is_some());
        #[cfg(not(test))]
        let scheme = b.scheme() == "https";
        info.scheme() == "s3"
            && cap.read
            && cap.read_with_if_match
            && info.name() == self.operator_name
            && info.root() == self.operator_root
            && !self.operator_name.is_empty()
            && !self.operator_root.is_empty()
            && self.operator_root.starts_with('/')
            && self.operator_root.ends_with('/')
            && self.scope.owner != [0; 32]
            && self.scope.item != [0; 32]
            && self.scope.epoch > 0
            && self.bytes > 0
            && self.bytes <= CHUNK * MAX_PARTS
            && s3_preview_strong_etag(&self.etag)
            && self.version_id.as_ref().is_none_or(|v| {
                !v.is_empty()
                    && v.len() <= 1024
                    && v.bytes().all(|c| (0x21..=0x7e).contains(&c) && c != b',')
            })
            && cloudsync_base::model::valid_path(&self.logical_path)
            && !self.logical_path.is_empty()
            && self.logical_path.len() <= 1024
            && self
                .logical_path
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'/' | b'-' | b'_' | b'.'))
            && !self
                .logical_path
                .split('/')
                .any(|v| v.is_empty() || v == "." || v == "..")
            && scheme
            && b.host_str().is_some()
            && b.username().is_empty()
            && b.password().is_none()
            && b.query().is_none()
            && b.fragment().is_none()
            && p.ends_with('/')
            && p.ends_with(&self.operator_root)
            && !p.contains("//")
            && !p.contains('%')
            && !p.contains('\\')
            && p.bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'/' | b'-' | b'_' | b'.'))
            && !p.split('/').any(|v| v == "." || v == "..")
    }
    fn path(&self) -> String {
        format!("files/{}", self.logical_path)
    }
    fn proof(&self) -> RemoteVersionProof {
        let mut h = blake3::Hasher::new();
        h.update(b"CloudSync Direct S3 conditional v1\0");
        h.update(&self.scope.owner);
        h.update(&self.scope.epoch.to_le_bytes());
        h.update(&self.scope.item);
        for v in [
            self.operator_name.as_str(),
            self.operator_root.as_str(),
            self.logical_path.as_str(),
            self.canonical_base.as_str(),
            self.etag.as_str(),
        ] {
            h.update(&(v.len() as u64).to_le_bytes());
            h.update(v.as_bytes());
        }
        if let Some(v) = &self.version_id {
            h.update(&[1]);
            h.update(&(v.len() as u64).to_le_bytes());
            h.update(v.as_bytes());
        } else {
            h.update(&[0]);
        }
        RemoteVersionProof::StrongConditional {
            token: *h.finalize().as_bytes(),
        }
    }
}
pub(crate) trait S3DirectReadOwner: Send + Sync {
    // Owner must positively bind exact Operator instance, ordinary Direct owner
    // epoch/selection/item/path and independently authenticated current ETag and
    // optional version metadata. Also attest signer needs no ambient credential
    // load/refresh/metadata network and exact endpoint trust. Default deny.
    fn current_direct_s3_grant(&self, _op: &Operator) -> Result<Option<S3DirectReadGrant>> {
        Ok(None)
    }
}
#[derive(Clone)]
struct Expected {
    uri: String,
    host: String,
    path: String,
    etag: String,
    version: Option<String>,
    range: String,
    content_range: String,
    len: u64,
}
impl Expected {
    fn new(g: &S3DirectReadGrant, start: u64, end: u64) -> Result<Self> {
        ensure!(
            start < end && end <= g.bytes && end - start <= CHUNK,
            "Direct S3 range bound"
        );
        let path = g.path();
        let url = g
            .canonical_base
            .join(&path)
            .map_err(|_| anyhow::anyhow!("invalid Direct S3 locator"))?;
        let host = url.host_str().context("Direct S3 authority")?;
        let host = if let Some(p) = url.port() {
            format!("{host}:{p}")
        } else {
            host.to_owned()
        };
        Ok(Self {
            uri: url.as_str().to_owned(),
            host,
            path,
            etag: g.etag.clone(),
            version: g.version_id.clone(),
            range: format!("bytes={}-{}", start, end - 1),
            content_range: format!("bytes {}-{}/{}", start, end - 1, g.bytes),
            len: end - start,
        })
    }
}
fn err(m: &'static str) -> opendal::Error {
    opendal::Error::new(ErrorKind::Unexpected, m).set_permanent()
}
fn one<'a>(h: &'a http::HeaderMap, n: http::HeaderName) -> opendal::Result<Option<&'a str>> {
    let v = h.get_all(n);
    let mut it = v.iter();
    let a = it
        .next()
        .map(|x| x.to_str())
        .transpose()
        .map_err(|_| err("invalid Direct S3 header"))?;
    if it.next().is_some() {
        return Err(err("duplicate Direct S3 header"));
    }
    Ok(a)
}
type Check = Arc<dyn Fn() -> Result<()> + Send + Sync>;
struct Gate<T: HttpTransport> {
    inner: T,
    e: Expected,
    check: Check,
    attempt: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
}
impl<T: HttpTransport> HttpTransport for Gate<T> {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if self.attempt.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(err("Direct S3 retry refused"));
        }
        (self.check)().map_err(|_| err("Direct S3 owner changed"))?;
        let e = &self.e;
        let h = req.headers();
        if req.method() != http::Method::GET
            || req.uri().to_string() != e.uri
            || !req.body().is_empty()
            || one(h, header::IF_MATCH)? != Some(e.etag.as_str())
            || one(h, header::RANGE)? != Some(e.range.as_str())
            || one(h, header::HOST)?.is_some_and(|v| v != e.host)
            || one(h, header::ACCEPT_ENCODING)?.is_some_and(|v| v != "identity")
            || one(h, header::IF_NONE_MATCH)?.is_some()
            || one(h, header::IF_MODIFIED_SINCE)?.is_some()
            || one(h, header::IF_UNMODIFIED_SINCE)?.is_some()
            || one(h, header::PROXY_AUTHORIZATION)?.is_some()
            || one(h, header::AUTHORIZATION)?.is_none_or(str::is_empty)
        {
            return Err(err("Direct S3 signed shape changed"));
        }
        (self.check)().map_err(|_| err("Direct S3 owner changed"))?;
        self.sent.fetch_add(1, Ordering::SeqCst);
        let response = self
            .inner
            .fetch(req)
            .await
            .map_err(|_| err("Direct S3 transport failed"))?;
        let (parts, body) = response.into_parts();
        let h = &parts.headers;
        let ver = http::HeaderName::from_static("x-amz-version-id");
        if parts.status.as_u16() != 206
            || one(h, header::ETAG)? != Some(e.etag.as_str())
            || one(h, ver)? != e.version.as_deref()
            || one(h, header::CONTENT_RANGE)? != Some(e.content_range.as_str())
            || one(h, header::CONTENT_ENCODING)?.is_some_and(|v| v != "identity")
            || one(h, header::CONTENT_LENGTH)?.is_none_or(|v| v.parse::<u64>().ok() != Some(e.len))
        {
            return Err(err("Direct S3 response proof/length mismatch"));
        }
        (self.check)().map_err(|_| err("Direct S3 owner changed"))?;
        // Filter empty transport frames so extra data after them cannot masquerade
        // as EOF. Bound application materialization to one exact 1MiB range.
        let mut body = body.map_inner(|s| {
            Box::new(s.filter(|v| {
                futures_util::future::ready(v.as_ref().map_or(true, |b| !b.is_empty()))
            }))
        });
        let mut out = Vec::with_capacity(e.len as usize);
        loop {
            let b = body
                .read()
                .await
                .map_err(|_| err("Direct S3 body failed"))?;
            if b.is_empty() {
                break;
            }
            if out
                .len()
                .checked_add(b.len())
                .is_none_or(|n| n as u64 > e.len)
            {
                return Err(err("Direct S3 body exceeds range"));
            }
            for chunk in b {
                out.extend_from_slice(&chunk);
            }
        }
        if out.len() as u64 != e.len {
            return Err(err("Direct S3 short body"));
        }
        (self.check)().map_err(|_| err("Direct S3 owner changed"))?;
        Ok(http::Response::from_parts(
            parts,
            HttpBody::new(
                futures_util::stream::iter(vec![Ok(Buffer::from(out))]),
                Some(e.len),
            ),
        ))
    }
}
pub(crate) struct S3DirectReader<A: S3DirectReadOwner> {
    op: Arc<Operator>,
    rt: Arc<tokio::runtime::Runtime>,
    owner: Arc<A>,
    grant: S3DirectReadGrant,
    security:cloudsync_base::storage_config::ConnectionSecurity,
}
impl<A: S3DirectReadOwner + 'static> S3DirectReader<A> {
    #[doc(hidden)] pub fn open(
        op: Arc<Operator>,
        rt: Arc<tokio::runtime::Runtime>,
        owner: Arc<A>,
    ) -> Result<Self> {
        Self::open_with_security(op,rt,owner,cloudsync_base::storage_config::ConnectionSecurity::default())
    }
    pub(crate) fn open_with_security(op:Arc<Operator>,rt:Arc<tokio::runtime::Runtime>,owner:Arc<A>,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{
        let grant = owner
            .current_direct_s3_grant(&op)?
            .context("ordinary Direct S3 owner grant absent")?;
        ensure!(grant.valid(&op), "ordinary Direct S3 grant invalid");
        let this = Self {
            op,
            rt,
            owner,
            grant,
            security,
        };
        this.check()?;
        Ok(this)
    }
    fn check(&self) -> Result<()> {
        ensure!(
            self.owner.current_direct_s3_grant(&self.op)?.as_ref() == Some(&self.grant),
            "Direct S3 owner/grant changed"
        );
        Ok(())
    }
    fn part<T: HttpTransport + 'static>(&self, start: u64, end: u64, inner: T) -> Result<Buffer> {
        self.check()?;
        let e = Expected::new(&self.grant, start, end)?;
        let op = self.op.clone();
        let owner = self.owner.clone();
        let grant = self.grant.clone();
        let check: Check = Arc::new(move || {
            ensure!(
                owner.current_direct_s3_grant(&op)?.as_ref() == Some(&grant),
                "Direct S3 owner/grant changed"
            );
            Ok(())
        });
        let attempt = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let gate = Gate {
            inner,
            e: e.clone(),
            check,
            attempt: attempt.clone(),
            sent: sent.clone(),
        };
        let bounded =
            self.op.as_ref().clone().with_context(
                OperationContext::new().with_http_transport(HttpTransporter::new(gate)),
            );
        let b = cloudsync_transfer_io::wait_on(&self.rt, async {
                bounded
                    .read_with(&e.path)
                    .if_match(&e.etag)
                    .range(start..end)
                    .await
            })
            .map_err(|_| anyhow::anyhow!("Direct exact S3 range failed"))?;
        ensure!(
            attempt.load(Ordering::SeqCst) == 1
                && sent.load(Ordering::SeqCst) == 1
                && b.len() as u64 == e.len,
            "Direct S3 exact dispatch/bytes mismatch"
        );
        self.check()?;
        Ok(b)
    }
    fn read_through<T: HttpTransport + Clone + 'static>(
        &self,
        expected: Option<RemoteVersion>,
        sink: &mut dyn Write,
        limit: u64,
        chunk: u64,
        inner: T,
    ) -> Result<RemoteVersion> {
        self.check()?;
        let g = &self.grant;
        ensure!(
            g.bytes <= limit && chunk > 0 && chunk <= CHUNK && g.bytes.div_ceil(chunk) <= MAX_PARTS,
            "Direct S3 bounded read refused"
        );
        if let Some(v) = expected {
            ensure!(
                v.scope == g.scope && v.proof == g.proof() && v.content.bytes == g.bytes,
                "Direct S3 expected version mismatch"
            );
        }
        let mut h = blake3::Hasher::new();
        let mut offset = 0;
        while offset < g.bytes {
            let end = offset + (g.bytes - offset).min(chunk);
            let b = self.part(offset, end, inner.clone())?;
            for v in b {
                h.update(&v);
                sink.write_all(&v)?;
            }
            offset = end;
        }
        let actual = RemoteVersion {
            scope: g.scope,
            proof: g.proof(),
            content: ContentVersion {
                bytes: offset,
                digest: *h.finalize().as_bytes(),
            },
        };
        self.check()?;
        ensure!(
            expected.is_none_or(|v| v == actual),
            "Direct S3 whole content changed"
        );
        Ok(actual)
    }
    // Version observation reads exact strong conditional content into sink only;
    // later stage read must match the full observed BLAKE3 and proof. No writes
    // or baseline adoption on observation. One reusable strict HTTP client.
    fn client(&self) -> Result<ReqwestTransport> {
        self.check()?;
        let client = crate::remote_store::storage_http_builder(self.security).no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| anyhow::anyhow!("Direct S3 strict client unavailable"))?;
        Ok(ReqwestTransport::new(client))
    }
    pub(crate) fn observe(&self, limit: u64) -> Result<RemoteVersion> {
        self.read_through(None, &mut std::io::sink(), limit, CHUNK, self.client()?)
    }
    pub(crate) fn read_version(
        &self,
        v: RemoteVersion,
        out: &mut dyn Write,
        limit: u64,
    ) -> Result<RemoteVersion> {
        self.read_through(Some(v), out, limit, CHUNK, self.client()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    struct Owner {
        op: Arc<Operator>,
        g: S3DirectReadGrant,
        active: Arc<AtomicBool>,
    }
    impl S3DirectReadOwner for Owner {
        fn current_direct_s3_grant(&self, op: &Operator) -> Result<Option<S3DirectReadGrant>> {
            Ok(
                (std::ptr::eq(op, self.op.as_ref()) && self.active.load(Ordering::SeqCst))
                    .then(|| self.g.clone()),
            )
        }
    }
    struct RejectNetwork;
    impl HttpTransport for RejectNetwork {
        async fn fetch(
            &self,
            _: http::Request<Buffer>,
        ) -> opendal::Result<http::Response<HttpBody>> {
            Err(err("fixture network forbidden"))
        }
    }
    #[derive(Clone)]
    struct Fake {
        g: S3DirectReadGrant,
        bytes: Vec<u8>,
        mode: u8,
        calls: Arc<AtomicUsize>,
        active: Arc<AtomicBool>,
    }
    impl HttpTransport for Fake {
        async fn fetch(
            &self,
            req: http::Request<Buffer>,
        ) -> opendal::Result<http::Response<HttpBody>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let range = req
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|x| x.strip_prefix("bytes="))
                .and_then(|x| x.split_once('-'))
                .ok_or_else(|| err("fixture range"))?;
            let a: usize = range.0.parse().map_err(|_| err("fixture range"))?;
            let b: usize = range.1.parse().map_err(|_| err("fixture range"))?;
            let mut data = self
                .bytes
                .get(a..=b)
                .ok_or_else(|| err("fixture range bounds"))?
                .to_vec();
            let mut etag = self.g.etag.clone();
            let mut ver = self.g.version_id.clone();
            let mut cr = format!("bytes {}-{}/{}", a, b, self.g.bytes);
            let mut status = 206;
            match self.mode {
                1 => status = 200,
                2 => etag = "\"wrong\"".into(),
                3 => ver = Some("wrong".into()),
                4 => cr = "bytes 0-0/999".into(),
                5 => {
                    data.pop();
                }
                6 => data.push(0),
                7 => status = 412,
                8 => self.active.store(false, Ordering::SeqCst),
                9 => {
                    data[0] ^= 1;
                }
                10 => status = 302,
                _ => {}
            }
            let mut r = http::Response::builder()
                .status(status)
                .header(header::ETAG, etag)
                .header(header::CONTENT_RANGE, cr);
            if let Some(v) = ver {
                r = r.header("x-amz-version-id", v);
            }
            if self.mode != 11 {
                r = r.header(header::CONTENT_LENGTH, (b - a + 1).to_string());
            }
            if self.mode == 12 {
                r = r.header(header::CONTENT_ENCODING, "gzip");
            }
            if self.mode == 13 {
                r = r.header(header::ETAG, "\"duplicate\"");
            }
            let chunks = if self.mode == 14 {
                vec![
                    Ok(Buffer::from(data)),
                    Ok(Buffer::new()),
                    Ok(Buffer::from(vec![1])),
                ]
            } else {
                vec![Ok(Buffer::from(data))]
            };
            Ok(
                r.body(HttpBody::new(futures_util::stream::iter(chunks), None))
                    .unwrap(),
            )
        }
    }
    #[test]
    #[ignore = "requires sterile AWS environment and disabled USN"]
    fn ordinary_direct_s3_exact_conditional_multi_range_synthetic() -> Result<()> {
        ensure!(
            std::env::var("CLOUDSYNC_USN_ACCESS").as_deref() == Ok("off"),
            "own fixture"
        );
        for n in [
            "AWS_PROFILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CONFIG_FILE",
            "AWS_SESSION_TOKEN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_ROLE_ARN",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            ensure!(
                std::env::var_os(n).is_none(),
                "ambient fixture credential setting"
            );
        }
        let rt = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        );
        let op = {
            let _r = rt.enter();
            Arc::new(
                Operator::from_iter::<opendal::services::S3>(
                    [
                        ("endpoint", "http://127.0.0.1:9"),
                        ("bucket", "cs-direct-synthetic"),
                        ("root", "/direct-owner/"),
                        ("region", "us-east-1"),
                        ("access_key_id", "synthetic-only"),
                        ("secret_access_key", "synthetic-only-not-a-real-secret"),
                        ("disable_config_load", "true"),
                        ("disable_ec2_metadata", "true"),
                        ("enable_virtual_host_style", "false"),
                    ]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned())),
                )?
                .with_context(
                    OperationContext::new()
                        .with_http_transport(HttpTransporter::new(RejectNetwork)),
                ),
            )
        };
        let bytes = b"owned synthetic exact object".to_vec();
        let g = S3DirectReadGrant {
            scope: ItemScope {
                owner: [1; 32],
                epoch: 2,
                item: [3; 32],
            },
            operator_name: op.info().name().to_owned(),
            operator_root: op.info().root().to_owned(),
            logical_path: "folder/a.bin".into(),
            canonical_base: reqwest013::Url::parse(
                "http://127.0.0.1:9/cs-direct-synthetic/direct-owner/",
            )?,
            etag: "\"exact-etag\"".into(),
            version_id: Some("owned-version-1".into()),
            bytes: bytes.len() as u64,
        };
        let active = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let reader = S3DirectReader::open(
            op.clone(),
            rt,
            Arc::new(Owner {
                op: op.clone(),
                g: g.clone(),
                active: active.clone(),
            }),
        )?;
        let fake = |mode| Fake {
            g: g.clone(),
            bytes: bytes.clone(),
            mode,
            calls: calls.clone(),
            active: active.clone(),
        };
        let v = reader.read_through(None, &mut std::io::sink(), 1024, 4, fake(0))?;
        ensure!(
            v.content.digest == *blake3::hash(&bytes).as_bytes()
                && v.proof == g.proof()
                && calls.load(Ordering::SeqCst) == g.bytes.div_ceil(4) as usize,
            "observation exact"
        );
        calls.store(0, Ordering::SeqCst);
        let mut out = Vec::new();
        ensure!(
            reader.read_through(Some(v), &mut out, 1024, 4, fake(0))? == v
                && out == bytes
                && calls.load(Ordering::SeqCst) == g.bytes.div_ceil(4) as usize,
            "stage exact"
        );
        for mode in [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14] {
            calls.store(0, Ordering::SeqCst);
            let mut out = Vec::new();
            ensure!(
                reader
                    .read_through(Some(v), &mut out, 1024, 4, fake(mode))
                    .is_err()
                    && calls.load(Ordering::SeqCst) == 1
                    && out.is_empty(),
                "invalid response forwarded/retried"
            );
            active.store(true, Ordering::SeqCst);
        }
        calls.store(0, Ordering::SeqCst);
        ensure!(
            reader
                .read_through(Some(v), &mut std::io::sink(), 1024, 4, fake(9))
                .is_err(),
            "whole altered content accepted"
        );
        // Reject malformed signed shapes before any fixture dispatch; duplicate
        // conditions and cross-origin URI never reach transport.
        let e = Expected::new(&g, 0, 4)?;
        for mode in 0..5 {
            calls.store(0, Ordering::SeqCst);
            let gate = Gate {
                inner: fake(0),
                e: e.clone(),
                check: Arc::new(|| Ok(())),
                attempt: Arc::new(AtomicUsize::new(0)),
                sent: Arc::new(AtomicUsize::new(0)),
            };
            let method = if mode == 1 {
                http::Method::HEAD
            } else {
                http::Method::GET
            };
            let uri = if mode == 0 {
                "http://127.0.0.1:1/other"
            } else {
                e.uri.as_str()
            };
            let mut req = http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, "Synthetic only")
                .header(
                    header::IF_MATCH,
                    if mode == 2 {
                        "\"wrong\""
                    } else {
                        e.etag.as_str()
                    },
                )
                .header(
                    header::RANGE,
                    if mode == 3 {
                        "bytes=0-0"
                    } else {
                        e.range.as_str()
                    },
                );
            if mode == 4 {
                req = req.header(header::IF_MATCH, e.etag.as_str());
            }
            ensure!(
                reader
                    .rt
                    .block_on(gate.fetch(req.body(Buffer::new())?))
                    .is_err()
                    && calls.load(Ordering::SeqCst) == 0,
                "unexpected signed shape dispatched"
            );
        }
        calls.store(0, Ordering::SeqCst);
        let gate = Gate {
            inner: fake(0),
            e: e.clone(),
            check: Arc::new(|| Ok(())),
            attempt: Arc::new(AtomicUsize::new(0)),
            sent: Arc::new(AtomicUsize::new(0)),
        };
        let exact = || {
            http::Request::builder()
                .method(http::Method::GET)
                .uri(e.uri.as_str())
                .header(header::AUTHORIZATION, "Synthetic only")
                .header(header::IF_MATCH, e.etag.as_str())
                .header(header::RANGE, e.range.as_str())
                .body(Buffer::new())
        };
        ensure!(
            reader.rt.block_on(gate.fetch(exact()?)).is_ok()
                && reader.rt.block_on(gate.fetch(exact()?)).is_err()
                && calls.load(Ordering::SeqCst) == 1,
            "raw repeat dispatched"
        );
        let mut wrong = v;
        wrong.scope.item = [4; 32];
        calls.store(0, Ordering::SeqCst);
        ensure!(
            reader
                .read_through(Some(wrong), &mut std::io::sink(), 1024, 4, fake(0))
                .is_err()
                && calls.load(Ordering::SeqCst) == 0,
            "wrong scope dispatched"
        );
        ensure!(
            reader
                .read_through(Some(v), &mut std::io::sink(), 1, 4, fake(0))
                .is_err()
                && calls.load(Ordering::SeqCst) == 0,
            "bound bypass"
        );
        active.store(false, Ordering::SeqCst);
        ensure!(
            reader
                .read_through(Some(v), &mut std::io::sink(), 1024, 4, fake(0))
                .is_err()
                && calls.load(Ordering::SeqCst) == 0,
            "revoked dispatch"
        );
        Ok(())
    }
    #[test]
    #[ignore = "owned numeric-loopback S3 conditional wire fixture; explicit sterile arm only"]
    fn ordinary_direct_s3_real_loopback_conditional_wire_206_and_stale_412() -> Result<()> {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        use std::time::{Duration, Instant};
        ensure!(
            std::env::var("CS_OWNED_DIRECT_S3_CONDITIONAL_ARM").as_deref()
                == Ok("direct-s3-conditional-wire-v1"),
            "owned fixture arm"
        );
        ensure!(
            std::env::var("CLOUDSYNC_USN_ACCESS").as_deref() == Ok("off"),
            "own fixture"
        );
        for n in [
            "AWS_PROFILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CONFIG_FILE",
            "AWS_SESSION_TOKEN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_ROLE_ARN",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ] {
            ensure!(std::env::var_os(n).is_none(), "ambient setting refused");
        }
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let authority = format!("127.0.0.1:{port}");
        let endpoint = format!("http://{authority}");
        let fixture = Arc::new(
            (0..(CHUNK as usize + 257))
                .map(|i| ((i * 17 + 31) % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let server_bytes = fixture.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server_authority = authority.clone();
        const PATH: &str = "/cs-direct-synthetic/direct-owner/files/folder/a.bin";
        const ETAG: &str = "\"owned-wire-v1\"";
        const VERSION: &str = "owned-wire-version-1";
        fn read_direct_wire_headers(stream: &mut TcpStream) -> Result<Vec<u8>> {
            stream.set_read_timeout(Some(Duration::from_millis(200)))?;
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut raw = Vec::with_capacity(1024);
            let mut one = [0u8; 1];
            while !raw.ends_with(b"\r\n\r\n") {
                ensure!(
                    Instant::now() < deadline && raw.len() < 8192,
                    "owned header bound"
                );
                match stream.read(&mut one) {
                    Ok(1) => raw.push(one[0]),
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue
                    }
                    _ => anyhow::bail!("owned header ended"),
                }
            }
            Ok(raw)
        }
        let server = std::thread::spawn(move || -> Result<(usize, usize)> {
            let deadline = Instant::now() + Duration::from_secs(25);
            let mut count = 0usize;
            let mut stale = 0usize;
            let expected = [
                (0, CHUNK - 1),
                (CHUNK, CHUNK + 256),
                (0, CHUNK - 1),
                (CHUNK, CHUNK + 256),
                (0, CHUNK - 1),
            ];
            loop {
                ensure!(Instant::now() < deadline, "owned server deadline");
                let (mut stream, peer) = match listener.accept() {
                    Ok(x) => x,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if server_stop.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => anyhow::bail!("owned accept failed"),
                };
                ensure!(
                    peer.ip().is_loopback() && count < expected.len(),
                    "unexpected peer or retry"
                );
                stream.set_nonblocking(false)?;
                let raw = read_direct_wire_headers(&mut stream)?;
                let text = std::str::from_utf8(&raw)?;
                let request_line = format!("GET {PATH} HTTP/1.1");
                let mut lines = text.split("\r\n");
                ensure!(
                    lines.next() == Some(request_line.as_str()),
                    "owned method/target"
                );
                let mut headers = std::collections::BTreeMap::<String, Vec<&str>>::new();
                for line in lines.take_while(|s| !s.is_empty()) {
                    let (name, value) = line.split_once(':').context("owned header grammar")?;
                    ensure!(
                        !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                        "owned header name"
                    );
                    headers
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(value.trim_matches([' ', '\t']));
                }
                let one = |name: &str| -> Result<Option<&str>> {
                    match headers.get(name) {
                        None => Ok(None),
                        Some(v) if v.len() == 1 => Ok(Some(v[0])),
                        _ => anyhow::bail!("duplicate owned proof header"),
                    }
                };
                let (start, end) = expected[count];
                ensure!(
                    one("host")? == Some(server_authority.as_str())
                        && one("if-match")? == Some(ETAG)
                        && one("range")? == Some(format!("bytes={start}-{end}").as_str()),
                    "owned exact conditional range"
                );
                ensure!(
                    one("authorization")?.is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 ")
                        && v.contains("Credential=synthetic-only/")),
                    "owned synthetic signed header"
                );
                ensure!(
                    one("content-length")?.is_none_or(|v| v == "0")
                        && one("transfer-encoding")?.is_none()
                        && one("proxy-authorization")?.is_none(),
                    "owned body/auth shape"
                );
                stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                count += 1;
                let current_etag = if count == 5 {
                    "\"owned-wire-v2\""
                } else {
                    ETAG
                };
                if one("if-match")? != Some(current_etag) {
                    ensure!(count == 5 && current_etag != ETAG, "owned stale state");
                    // Synthetic peer version changed after the observed/readback bytes. The
                    // old If-Match is genuinely rejected on the wire, not by a fake transport.
                    stream.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                    stale += 1;
                } else {
                    let body = &server_bytes[start as usize..=end as usize];
                    let h=format!("HTTP/1.1 206 Partial Content\r\nETag: {ETAG}\r\nx-amz-version-id: {VERSION}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",server_bytes.len(),body.len());
                    stream.write_all(h.as_bytes())?;
                    stream.write_all(body)?;
                }
                stream.flush()?;
            }
            ensure!(count == 5 && stale == 1, "owned exact wire request census");
            Ok((count, stale))
        });
        let result = (|| -> Result<()> {
            let rt = Arc::new(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?,
            );
            let op = {
                let _r = rt.enter();
                Arc::new(
                    Operator::from_iter::<opendal::services::S3>(
                        [
                            ("endpoint", endpoint.as_str()),
                            ("bucket", "cs-direct-synthetic"),
                            ("root", "/direct-owner/"),
                            ("region", "us-east-1"),
                            ("access_key_id", "synthetic-only"),
                            ("secret_access_key", "synthetic-only-not-a-real-secret"),
                            ("disable_config_load", "true"),
                            ("disable_ec2_metadata", "true"),
                            ("enable_virtual_host_style", "false"),
                        ]
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned())),
                    )?
                    .with_context(
                        OperationContext::new()
                            .with_http_transport(HttpTransporter::new(RejectNetwork)),
                    ),
                )
            };
            let g = S3DirectReadGrant {
                scope: ItemScope {
                    owner: [1; 32],
                    epoch: 2,
                    item: [3; 32],
                },
                operator_name: op.info().name().to_owned(),
                operator_root: op.info().root().to_owned(),
                logical_path: "folder/a.bin".into(),
                canonical_base: reqwest013::Url::parse(&format!(
                    "{endpoint}/cs-direct-synthetic/direct-owner/"
                ))?,
                etag: ETAG.into(),
                version_id: Some(VERSION.into()),
                bytes: fixture.len() as u64,
            };
            let active = Arc::new(AtomicBool::new(true));
            let reader = S3DirectReader::open(
                op.clone(),
                rt,
                Arc::new(Owner {
                    op: op.clone(),
                    g: g.clone(),
                    active,
                }),
            )?;
            let observed = reader.observe(fixture.len() as u64)?;
            ensure!(
                observed.content.bytes == fixture.len() as u64
                    && observed.content.digest == *blake3::hash(&fixture).as_bytes()
                    && observed.proof == g.proof(),
                "owned exact wire observation"
            );
            let mut stage = Vec::new();
            ensure!(
                reader.read_version(observed, &mut stage, fixture.len() as u64)? == observed
                    && stage.as_slice() == fixture.as_slice(),
                "owned exact wire stage"
            );
            let mut denied = Vec::new();
            ensure!(
                reader
                    .read_version(observed, &mut denied, fixture.len() as u64)
                    .is_err()
                    && denied.is_empty(),
                "stale conditional read copied bytes"
            );
            Ok(())
        })();
        // Permit a bounded extra accept window to catch any late unexpected retry.
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Ordering::SeqCst);
        let counts = server
            .join()
            .map_err(|_| anyhow::anyhow!("owned server panic"))??;
        result?;
        ensure!(counts == (5, 1), "owned wire terminal");
        eprintln!("owned Direct S3 conditional wire: 4 exact 206 reads, 1 stale 412, 0 retries, 0 stale bytes");
        Ok(())
    }
}
