//! Native S3 multipart control. Keep OpenDAL's endpoint, key encoding and
//! configured root. Never forward client Authorization to the upstream.
use cloudsync_store::remote_store::{Config, Store};
use anyhow::{ensure, Context, Result};
use axum::http::{HeaderMap, Method, Request};
use reqsign_aws_v4::{Credential, RequestSigner, StaticCredentialProvider};
use reqwest013::{Body, Client, Response};
use serde::Deserialize;
use std::time::Duration;

pub struct Native {
    op: opendal::Operator,
    signer: reqsign_core::Signer<Credential>,
    client: Client,
    init: HeaderMap,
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
async fn xml<T: serde::de::DeserializeOwned>(mut r: Response) -> Result<T> {
    let mut data = Vec::new();
    while let Some(b) = r.chunk().await? {
        ensure!(
            data.len()
                .checked_add(b.len())
                .is_some_and(|n| n <= 1024 * 1024),
            "oversized S3 control response"
        );
        data.extend_from_slice(&b);
    }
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