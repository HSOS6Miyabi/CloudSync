//! Native S3 multipart control. Keep OpenDAL's endpoint, key encoding and
//! configured root. Never forward client Authorization to the upstream.
use cloudsync_store::remote_store::{Config, Store};
use anyhow::{ensure, Context, Result};
use axum::http::{HeaderMap, Method, Request};
use cloudsync_workspace_state::multipart_authority::is_strong_etag;
use reqsign_aws_v4::{Credential, RequestSigner, StaticCredentialProvider};
use reqwest013::{Body, Client, Response};
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::OnceCell;

pub struct Native {
    op: opendal::Operator,
    signer: reqsign_core::Signer<Credential>,
    client: Client,
    init: HeaderMap,
    conditional_mpu_qualified: OnceCell<bool>,
}
#[derive(Deserialize)]
struct Initiated {
    #[serde(rename = "UploadId")]
    id: String,
}
#[derive(Deserialize)]
struct Completed {
    #[serde(rename = "ETag")]
    tag: String,
}
#[derive(Deserialize)]
struct S3ErrorXml {
    #[serde(rename = "Code")]
    code: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

/// Strictly classified result of a conditional `CompleteMultipartUpload`.
/// Only `PreconditionFailed412` proves no publication side effect.
/// Network errors, 5xx, invalid XML, S3 `<Error>` inside HTTP 200, or
/// missing/weak/unquoted ETags are ALL `Unknown` and MUST NEVER trigger
/// blind abort, retry, or delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompleteOutcome {
    Positive {
        strong_etag: String,
        version_id: Option<String>,
    },
    PreconditionFailed412 {
        status: u16,
        code: Option<String>,
        message: Option<String>,
    },
    Unknown {
        reason: String,
    },
}

pub fn unquote(s: &str) -> String {
    s.trim_matches('"').to_owned()
}

/// Raw native multipart deliberately cannot ignore a separately configured
/// OpenDAL checksum contract (including the provider's serde alias).
fn requires_opendal_options(o:&std::collections::BTreeMap<String,String>)->bool{
    ["role_arn","server_side_encryption_customer_key","checksum_algorithm","aws_checksum_algorithm"]
        .iter().any(|k|o.get(*k).is_some_and(|v|!v.is_empty()))
        ||["skip_signature","enable_request_payer"]
            .iter().any(|k|o.get(*k).is_some_and(|v|v=="true"))
}impl Native {
    pub fn open(cfg: &Config, store: &Store) -> Result<Option<Self>> {
        let Store::Remote {
            op,
            multipart: Some(_),
            ..
        } = store
        else {
            return Ok(None);
        };
        let mut o = cfg.options.clone();
        for (k, v) in &cfg.credentials {
            o.insert(k.clone(), std::env::var(v)?);
        }
        // Don't silently change IAM or encryption semantics for advanced configurations.
        if requires_opendal_options(&o)

        {
            return Ok(None);
        }
        let (Some(ak), Some(sk)) = (o.get("access_key_id"), o.get("secret_access_key")) else {
            return Ok(None);
        };
        let mut provider = StaticCredentialProvider::new(ak, sk);
        if let Some(t) = o.get("session_token").filter(|v| !v.is_empty()) {
            provider = provider.with_session_token(t)
        }
        let region = o
            .get("region")
            .filter(|v| !v.is_empty())
            .map_or("us-east-1", String::as_str);
        let signer = reqsign_core::Signer::new(
            reqsign_core::Context::new(),
            provider,
            RequestSigner::new("s3", region),
        );
        // Use the same configured certificate policy as the storage driver,
        // including its strict default. Native S3 multipart control requests
        // are signed/mutating, so they always use the single-send client:
        // never follow a redirect, copy a signature or re-sign a Location.
        let client = cloudsync_store::remote_store::storage_http_builder(cfg.connection_security()?)
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(300))
            .build()?;
        let mut init = HeaderMap::new();
        for (k, h) in [
            ("server_side_encryption", "x-amz-server-side-encryption"),
            (
                "server_side_encryption_aws_kms_key_id",
                "x-amz-server-side-encryption-aws-kms-key-id",
            ),
            ("default_storage_class", "x-amz-storage-class"),
            ("default_acl", "x-amz-acl"),
        ] {
            if let Some(v) = o.get(k).filter(|v| !v.is_empty()) {
                init.insert(h, v.parse()?);
            }
        }
        Ok(Some(Self {
            op: op.clone(),
            signer,
            client,
            init,
            conditional_mpu_qualified: OnceCell::new(),
        }))
    }
    async fn url(&self, key: &str) -> Result<reqwest013::Url> {
        let presigned = self.op.presign_read(key, Duration::from_secs(300)).await?;
        let mut url = reqwest013::Url::parse(&presigned.uri().to_string())?;
        url.set_query(None);
        Ok(url)
    }
    async fn signed(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        headers: HeaderMap,
        ttl: Option<Duration>,
    ) -> Result<axum::http::request::Parts> {
        let mut url = self.url(key).await?;
        url.query_pairs_mut().extend_pairs(query.iter().copied());
        let mut parts = Request::builder()
            .method(method)
            .uri(url.as_str())
            .body(())?
            .into_parts()
            .0;
        parts.headers = headers;
        self.signer.sign(&mut parts, ttl).await?;
        Ok(parts)
    }
    async fn send(
        &self,
        method: Method,
        key: &str,
        q: &[(&str, &str)],
        headers: HeaderMap,
        body: Body,
    ) -> Result<Response> {
        let abort = method == Method::DELETE;
        let req = self.signed(method, key, q, headers, None).await?;
        let response = self
            .client
            .request(req.method, req.uri.to_string())
            .headers(req.headers)
            .body(body)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        ensure!(
            response.status().is_success() || (abort && response.status() == 404),
            "S3 returned {}",
            response.status()
        );
        Ok(response)
    }
    pub async fn begin(&self, key: &str) -> Result<String> {
        let r = self
            .send(
                Method::POST,
                key,
                &[("uploads", "")],
                self.init.clone(),
                Body::from(""),
            )
            .await?;
        let id = xml::<Initiated>(r).await?.id;
        ensure!(
            !id.is_empty() && id.len() <= 4096,
            "invalid upstream upload ID"
        );
        Ok(id)
    }
    pub async fn sign_part(&self, key: &str, id: &str, n: i32, len: u64) -> Result<String> {
        let mut headers = HeaderMap::new();
        headers.insert("content-length", len.into());
        let req = self
            .signed(
                Method::PUT,
                key,
                &[("partNumber", &n.to_string()), ("uploadId", id)],
                headers,
                Some(Duration::from_secs(900)),
            )
            .await?;
        Ok(req.uri.to_string())
    }
    pub async fn part_strong(
        &self,
        key: &str,
        id: &str,
        n: i32,
        len: u64,
        md5: Option<&str>,
        body: Body,
    ) -> Result<String> {
        let mut headers = HeaderMap::new();
        headers.insert("content-length", len.into());
        if let Some(hash) = md5 {
            headers.insert("content-md5", hash.parse()?);
        }
        let r = self
            .send(
                Method::PUT,
                key,
                &[("partNumber", &n.to_string()), ("uploadId", id)],
                headers,
                body,
            )
            .await?;
        let raw = r
            .headers()
            .get("etag")
            .context("missing upstream part ETag")?
            .to_str()
            .context("non-ASCII upstream part ETag")?
            .trim();
        ensure!(
            is_strong_etag(raw),
            "upstream part ETag is not a genuine quoted strong validator: {raw:?}"
        );
        Ok(raw.to_owned())
    }
    pub async fn part(
        &self,
        key: &str,
        id: &str,
        n: i32,
        len: Option<u64>,
        md5: Option<&str>,
        body: Body,
    ) -> Result<String> {
        let mut headers = HeaderMap::new();
        if let Some(len) = len {
            headers.insert("content-length", len.into());
        }
        if let Some(hash) = md5 {
            headers.insert("content-md5", hash.parse()?);
        }
        let r = self
            .send(
                Method::PUT,
                key,
                &[("partNumber", &n.to_string()), ("uploadId", id)],
                headers,
                body,
            )
            .await?;
        Ok(unquote(
            r.headers()
                .get("etag")
                .context("missing upstream ETag")?
                .to_str()?,
        ))
    }
    pub async fn copy_part(
        &self,
        key: &str,
        id: &str,
        n: i32,
        src: &str,
        range: Option<&str>,
        condition: Option<&str>,
    ) -> Result<String> {
        let url = self.url(src).await?;
        let mut headers = HeaderMap::new();
        let path = url.path();
        let bucket = self.op.info().name().to_owned();
        let source = if url
            .host_str()
            .is_some_and(|host| host.starts_with(&format!("{bucket}.")))
            && !path.starts_with(&format!("/{bucket}/"))
        {
            format!("/{bucket}{path}")
        } else {
            path.to_string()
        };
        headers.insert("x-amz-copy-source", source.parse()?);
        if let Some(range) = range {
            headers.insert("x-amz-copy-source-range", range.parse()?);
        }
        if let Some(tag) = condition {
            headers.insert("x-amz-copy-source-if-match", tag.parse()?);
        }
        let r = self
            .send(
                Method::PUT,
                key,
                &[("partNumber", &n.to_string()), ("uploadId", id)],
                headers,
                Body::from(""),
            )
            .await?;
        Ok(unquote(&xml::<Completed>(r).await?.tag))
    }
    /// Single conditional `CompleteMultipartUpload` preserving exact strong
    /// validator ETags (no silent unquoting or quote fabrication) and strictly
    /// distinguishing exact HTTP 412 PreconditionFailed from Unknown outcomes.
    pub async fn complete_conditional(
        &self,
        key: &str,
        id: &str,
        parts: &[(i32, String)],
        create_only: bool,
        if_match: Option<&str>,
    ) -> CompleteOutcome {
        let mut body = String::from("<CompleteMultipartUpload>");
        for (n, strong_tag) in parts {
            if !is_strong_etag(strong_tag) {
                return CompleteOutcome::Unknown {
                    reason: format!("part {n} ETag is not a valid strong validator"),
                };
            }
            let escaped = quick_xml::escape::escape(strong_tag.as_str());
            body.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{escaped}</ETag></Part>"
            ));
        }
        body.push_str("</CompleteMultipartUpload>");
        let mut headers = HeaderMap::new();
        let Ok(ct) = "application/xml".parse() else {
            return CompleteOutcome::Unknown {
                reason: "invalid content-type header".into(),
            };
        };
        headers.insert("content-type", ct);
        if create_only {
            headers.insert("if-none-match", axum::http::HeaderValue::from_static("*"));
        } else if let Some(expected) = if_match {
            if !is_strong_etag(expected) {
                return CompleteOutcome::Unknown {
                    reason: "if_match precondition is not a valid strong validator".into(),
                };
            }
            match expected.parse() {
                Ok(v) => {
                    headers.insert("if-match", v);
                }
                Err(_) => {
                    return CompleteOutcome::Unknown {
                        reason: "invalid if-match header value".into(),
                    };
                }
            }
        }
        let req = match self
            .signed(Method::POST, key, &[("uploadId", id)], headers, None)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return CompleteOutcome::Unknown {
                    reason: format!("signing CompleteMultipartUpload failed: {e}"),
                };
            }
        };
        let response = match self
            .client
            .request(req.method, req.uri.to_string())
            .headers(req.headers)
            .body(body)
            .send()
            .await
            .map_err(|e| e.without_url())
        {
            Ok(r) => r,
            Err(e) => {
                return CompleteOutcome::Unknown {
                    reason: format!("transport error during CompleteMultipartUpload: {e}"),
                };
            }
        };
        let status = response.status();
        let version_id = response
            .headers()
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let raw_bytes = match read_bounded_response(response, 1024 * 1024).await {
            Ok(b) => b,
            Err(e) => {
                return CompleteOutcome::Unknown {
                    reason: format!("failed reading CompleteMultipartUpload response ({status}): {e}"),
                };
            }
        };
        if status.as_u16() == 412 {
            let err_xml = quick_xml::de::from_reader::<_, S3ErrorXml>(raw_bytes.as_slice()).ok();
            return CompleteOutcome::PreconditionFailed412 {
                status: 412,
                code: err_xml.as_ref().and_then(|e| e.code.clone()),
                message: err_xml.and_then(|e| e.message),
            };
        }
        if !status.is_success() {
            return CompleteOutcome::Unknown {
                reason: format!("CompleteMultipartUpload returned HTTP {}", status.as_u16()),
            };
        }
        // S3 can return HTTP 200 with an <Error> XML document for async errors.
        if let Ok(err_xml) = quick_xml::de::from_reader::<_, S3ErrorXml>(raw_bytes.as_slice()) {
            if err_xml.code.is_some() {
                return CompleteOutcome::Unknown {
                    reason: format!(
                        "S3 Error inside HTTP 200 CompleteMultipartUpload: {:?}",
                        err_xml.code
                    ),
                };
            }
        }
        let completed = match quick_xml::de::from_reader::<_, Completed>(raw_bytes.as_slice()) {
            Ok(c) => c,
            Err(e) => {
                return CompleteOutcome::Unknown {
                    reason: format!("invalid CompleteMultipartUpload XML: {e}"),
                };
            }
        };
        let tag = completed.tag.trim();
        if !is_strong_etag(tag) {
            return CompleteOutcome::Unknown {
                reason: format!(
                    "CompleteMultipartUpload ETag is not a genuine quoted strong validator: {tag:?}"
                ),
            };
        }
        CompleteOutcome::Positive {
            strong_etag: tag.to_owned(),
            version_id,
        }
    }

    /// Independent bounded streaming readback bound to exact strong ETag
    /// (`If-Match`), verifying exact wire byte length and BLAKE3 digest with
    /// zero temp files and bounded memory.
    pub async fn verify_bounded_readback(
        &self,
        key: &str,
        expected_wire_len: u64,
        expected_wire_b3: &str,
        expected_strong_etag: &str,
    ) -> Result<String> {
        ensure!(
            is_strong_etag(expected_strong_etag),
            "readback requires genuine strong ETag"
        );
        let mut headers = HeaderMap::new();
        headers.insert("if-match", expected_strong_etag.parse()?);
        let req = self.signed(Method::GET, key, &[], headers, None).await?;
        let mut response = self
            .client
            .request(req.method, req.uri.to_string())
            .headers(req.headers)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        ensure!(
            response.status().is_success(),
            "S3 conditional readback failed with HTTP {}",
            response.status()
        );
        let observed_etag = response
            .headers()
            .get("etag")
            .context("readback missing ETag header")?
            .to_str()
            .context("readback non-ASCII ETag")?
            .trim()
            .to_owned();
        ensure!(
            is_strong_etag(&observed_etag) && observed_etag == expected_strong_etag,
            "S3 readback strong ETag mismatch: got {observed_etag:?}, expected {expected_strong_etag:?}"
        );
        if let Some(cl) = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
        {
            ensure!(
                cl == expected_wire_len,
                "S3 readback Content-Length {cl} != expected {expected_wire_len}"
            );
        }
        let mut hasher = blake3::Hasher::new();
        let mut total = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url())? {
            total = total
                .checked_add(chunk.len() as u64)
                .context("readback size overflow")?;
            ensure!(
                total <= expected_wire_len,
                "S3 readback exceeded expected wire length {expected_wire_len}"
            );
            hasher.update(&chunk);
        }
        ensure!(
            total == expected_wire_len,
            "S3 readback truncated: read {total}, expected {expected_wire_len}"
        );
        let observed_b3 = hasher.finalize().to_hex().to_string();
        ensure!(
            observed_b3 == expected_wire_b3,
            "S3 readback BLAKE3 mismatch: got {observed_b3}, expected {expected_wire_b3}"
        );
        Ok(observed_etag)
    }

    async fn delete_probe_object(&self, key: &str) -> Result<()> {
        self.send(Method::DELETE, key, &[], HeaderMap::new(), Body::from(""))
            .await?;
        Ok(())
    }

    /// Live qualification of this Native S3 transport's conditional
    /// `CompleteMultipartUpload` (`If-None-Match: *` -> exact HTTP 412 on
    /// conflict, genuine strong ETag preservation, and `If-Match` bounded
    /// readback). Cached once per `Native` instance; never borrows OpenDAL's
    /// separate qualification.
    pub async fn qualify_conditional_multipart(&self, probe_prefix: &str) -> bool {
        *self
            .conditional_mpu_qualified
            .get_or_init(|| async {
                self.run_conditional_mpu_probe(probe_prefix).await.is_ok()
            })
            .await
    }

    async fn run_conditional_mpu_probe(&self, probe_prefix: &str) -> Result<()> {
        let leaf = format!(".cloudsync-mpu-qualify-{}", uuid::Uuid::new_v4().simple());
        let key = if probe_prefix.is_empty() {
            leaf
        } else {
            format!("{}/{leaf}", probe_prefix.trim_matches('/'))
        };
        let payload_a = b"cloudsync-native-mpu-qualify-a";
        let payload_b = b"cloudsync-native-mpu-qualify-b-different";
        let b3_a = blake3::hash(payload_a).to_hex().to_string();

        let id1 = self.begin(&key).await?;
        let tag1 = match self
            .part_strong(&key, &id1, 1, payload_a.len() as u64, None, Body::from(&payload_a[..]))
            .await
        {
            Ok(t) => t,
            Err(e) => {
                let _ = self.abort(&key, &id1).await;
                return Err(e);
            }
        };
        let etag_a = match self
            .complete_conditional(&key, &id1, &[(1, tag1)], true, None)
            .await
        {
            CompleteOutcome::Positive { strong_etag, .. } => strong_etag,
            other => {
                anyhow::bail!("Native S3 MPU probe initial create failed: {other:?}");
            }
        };
        let probe_result = async {
            self.verify_bounded_readback(&key, payload_a.len() as u64, &b3_a, &etag_a)
                .await?;
            let id2 = self.begin(&key).await?;
            let tag2 = match self
                .part_strong(&key, &id2, 1, payload_b.len() as u64, None, Body::from(&payload_b[..]))
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    let _ = self.abort(&key, &id2).await;
                    return Err(e);
                }
            };
            match self
                .complete_conditional(&key, &id2, &[(1, tag2)], true, None)
                .await
            {
                CompleteOutcome::PreconditionFailed412 { .. } => {
                    let _ = self.abort(&key, &id2).await;
                }
                other => {
                    anyhow::bail!(
                        "Native S3 MPU probe did not enforce 412 PreconditionFailed on If-None-Match:*: {other:?}"
                    );
                }
            }
            // Confirm original object bytes and strong ETag survived untouched.
            self.verify_bounded_readback(&key, payload_a.len() as u64, &b3_a, &etag_a)
                .await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let _ = self.delete_probe_object(&key).await;
        probe_result
    }

    pub async fn complete(
        &self,
        key: &str,
        id: &str,
        parts: &[(i32, String)],
        new: bool,
    ) -> Result<String> {
        let mut body = String::from("<CompleteMultipartUpload>");
        for (n, tag) in parts {
            let tag = quick_xml::escape::escape(tag.as_str());
            body.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>\"{tag}\"</ETag></Part>"
            ));
        }
        body.push_str("</CompleteMultipartUpload>");
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/xml".parse()?);
        if new {
            headers.insert("if-none-match", "*".parse()?);
        }
        let r = self
            .send(Method::POST, key, &[("uploadId", id)], headers, body.into())
            .await?;
        // A successful HTTP status may still carry an S3 Error XML document.
        Ok(unquote(&xml::<Completed>(r).await?.tag))
    }
    pub async fn abort(&self, key: &str, id: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            key,
            &[("uploadId", id)],
            HeaderMap::new(),
            Body::from(""),
        )
        .await?;
        Ok(())
    }
}
async fn read_bounded_response(mut r: Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(b) = r.chunk().await.map_err(|e| e.without_url())? {
        ensure!(
            data.len()
                .checked_add(b.len())
                .is_some_and(|n| n <= max_bytes),
            "oversized S3 control response"
        );
        data.extend_from_slice(&b);
    }
    Ok(data)
}

async fn xml<T: serde::de::DeserializeOwned>(r: Response) -> Result<T> {
    let data = read_bounded_response(r, 1024 * 1024).await?;
    Ok(quick_xml::de::from_reader(data.as_slice())?)
}

#[cfg(test)]
#[test]
fn native_signed_multipart_never_follows_even_explicit_redirect_permissions()->Result<()>{
    use cloudsync_store::remote_store::OpenStore;
    use std::{io::{Read,Write},net::TcpListener,thread,time::Instant};
    let source=TcpListener::bind(("127.0.0.1",0))?;
    source.set_nonblocking(true)?;
    let target=TcpListener::bind(("127.0.0.1",0))?;
    target.set_nonblocking(true)?;
    let endpoint=format!("http://{}",source.local_addr()?);
    let redirect=format!("http://{}/must-not-dispatch",target.local_addr()?);
    let worker=thread::spawn(move||->Result<()>{
        let deadline=Instant::now()+Duration::from_secs(10);
        let mut socket=loop{
            match source.accept(){
                Ok((s,_))=>break s,
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>thread::sleep(Duration::from_millis(5)),
                Err(e)=>return Err(e.into()),
            }
        };
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut head=Vec::new();let mut byte=[0;1];
        while !head.ends_with(b"\r\n\r\n"){
            socket.read_exact(&mut byte)?;head.push(byte[0]);ensure!(head.len()<32768,"fixture request too large");
        }
        let head=String::from_utf8(head)?;
        ensure!(head.starts_with("POST ")&&head.lines().next().is_some_and(|v|v.contains("uploads")),"unexpected multipart start");
        ensure!(head.to_ascii_lowercase().contains("authorization: aws4-hmac-sha256"),"owned request must be signed");
        write!(socket,"HTTP/1.1 302 Found\r\nLocation: {redirect}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        Ok(())
    });
    let cfg:Config=serde_json::from_value(serde_json::json!({
        "backend":"s3","processor_family":"cloudsync","options":{
            "endpoint":endpoint,"bucket":"owned-fixture-bucket","root":"/","region":"us-east-1",
            "access_key_id":"dummy-fixture-access","secret_access_key":"dummy-fixture-secret-only",
            "disable_ec2_metadata":"true","disable_config_load":"true",
            "follow_redirects":"true","allow_cross_domain_redirects":"true","allow_credential_forwarding":"true"
        }
    }))?;
    let store=cfg.open()?;
    let native=Native::open(&cfg,&store)?.context("owned Native S3 control unavailable")?;
    let result=cloudsync_transfer_io::wait(native.begin("fixture-object"));
    worker.join().unwrap()?;
    ensure!(result.unwrap_err().to_string().contains("302"),"signed redirect must be a terminal refusal");
    ensure!(target.accept().is_err(),"signed request was dispatched to redirected endpoint");
    Ok(())
}

#[cfg(test)]
#[test]
fn native_multipart_must_not_bypass_explicit_opendal_checksum_alias(){
    use std::collections::BTreeMap;
    assert!(!requires_opendal_options(&BTreeMap::new()));
    for key in ["checksum_algorithm","aws_checksum_algorithm"]{
        for checksum in ["crc32c","md5"]{
            assert!(requires_opendal_options(&BTreeMap::from([(key.into(),checksum.into())])));
        }
    }
    assert!(requires_opendal_options(&BTreeMap::from([("skip_signature".into(),"true".into())])));
}


#[cfg(test)]
#[test]
fn native_complete_conditional_classifies_strong_etag_412_and_unknown_strictly() -> Result<()> {
    use cloudsync_store::remote_store::OpenStore;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
    };

    let make_resp = |status: &str, extra_headers: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let responses: Arc<Mutex<std::collections::VecDeque<String>>> = Arc::new(Mutex::new(
        std::collections::VecDeque::from([
            // 1. part_strong with weak ETag -> must reject
            make_resp("200 OK", "ETag: W/\"weak1\"\r\n", ""),
            // 2. part_strong with unquoted ETag -> must reject
            make_resp("200 OK", "ETag: unquoted1\r\n", ""),
            // 3. part_strong with genuine strong ETag -> must preserve verbatim
            make_resp("200 OK", "ETag: \"part1etag\"\r\n", ""),
            // 4. complete_conditional -> Positive with strong ETag
            make_resp("200 OK", "Content-Type: application/xml\r\n", "<CompleteMultipartUploadResult><ETag>&quot;final-strong-1&quot;</ETag></CompleteMultipartUploadResult>"),
            // 5. complete_conditional -> exact HTTP 412 PreconditionFailed
            make_resp("412 Precondition Failed", "Content-Type: application/xml\r\n", "<Error><Code>PreconditionFailed</Code><Message>already exists</Message></Error>"),
            // 6. complete_conditional -> HTTP 503 -> Unknown (NEVER 412)
            make_resp("503 Service Unavailable", "", ""),
            // 7. complete_conditional -> HTTP 200 with S3 <Error> XML -> Unknown
            make_resp("200 OK", "Content-Type: application/xml\r\n", "<Error><Code>InternalError</Code><Message>try again</Message></Error>"),
            // 8. complete_conditional -> HTTP 200 with unquoted ETag -> Unknown (never fake quotes!)
            make_resp("200 OK", "Content-Type: application/xml\r\n", "<CompleteMultipartUploadResult><ETag>unquoted-tag</ETag></CompleteMultipartUploadResult>"),
            // 9. complete_conditional -> HTTP 200 with invalid XML -> Unknown
            make_resp("200 OK", "Content-Type: application/xml\r\n", "<not-valid-xml"),
        ]),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let q = responses.clone();
    let total_reqs = q.lock().unwrap().len();
    let server = thread::spawn(move || -> Result<()> {
        for _ in 0..total_reqs {
            let (mut sock, _) = listener.accept()?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b)?;
                buf.push(b[0]);
            }
            let head = String::from_utf8_lossy(&buf);
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if cl > 0 {
                let mut body = vec![0u8; cl];
                sock.read_exact(&mut body)?;
            }
            let resp = q.lock().unwrap().pop_front().unwrap();
            sock.write_all(resp.as_bytes())?;
            sock.flush()?;
        }
        Ok(())
    });

    let cfg: Config = serde_json::from_value(serde_json::json!({
        "backend": "s3",
        "processor_family": "cloudsync",
        "options": {
            "endpoint": endpoint,
            "bucket": "owned-native-test",
            "root": "/",
            "region": "us-east-1",
            "access_key_id": "test-ak",
            "secret_access_key": "test-sk",
            "disable_ec2_metadata": "true",
            "disable_config_load": "true"
        }
    }))?;
    let store = cfg.open()?;
    let native = Native::open(&cfg, &store)?.context("Native S3 unavailable")?;

    cloudsync_transfer_io::wait(async {
        assert!(native.part_strong("k", "u1", 1, 3, None, Body::from("abc")).await.is_err());
        assert!(native.part_strong("k", "u1", 1, 3, None, Body::from("abc")).await.is_err());
        let strong = native.part_strong("k", "u1", 1, 3, None, Body::from("abc")).await?;
        assert_eq!(strong, "\"part1etag\"");

        let parts = vec![(1, strong)];
        assert_eq!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::Positive {
                strong_etag: "\"final-strong-1\"".into(),
                version_id: None,
            }
        );
        assert!(matches!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::PreconditionFailed412 { status: 412, .. }
        ));
        assert!(matches!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::Unknown { .. }
        ));
        assert!(matches!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::Unknown { .. }
        ));
        assert!(matches!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::Unknown { .. }
        ));
        assert!(matches!(
            native.complete_conditional("k", "u1", &parts, true, None).await,
            CompleteOutcome::Unknown { .. }
        ));
        Ok::<_, anyhow::Error>(())
    })?;
    server.join().unwrap()?;
    Ok(())
}
