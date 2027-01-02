//! Bounded whole-object HTTP verification. No changes to public Stat or SDK
//! contracts; this is an internal read-only ordinary object adapter.
use anyhow::{ensure, Context, Result};
use futures_util::StreamExt;
use opendal::Operator;
use std::io::Write;

pub(super) fn strong_etag(value: &str) -> bool {
    value.len() > 2
        && value.len() <= 256
        && value.starts_with('"')
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|b| (0x21..=0x7e).contains(b) && !matches!(*b, b'"' | b',' | b'*'))
}

/// Reuse the same strong version on every read. Consume completions in
/// offset order. Keep the last range open-ended to detect surplus bytes.
pub(super) async fn copy_version_ranges(
    op: &Operator, path: &str, size: u64, tag: &str, out: &mut impl Write,
) -> Result<blake3::Hasher> {
    const PART: u64 = 4 << 20;
    ensure!(strong_etag(tag) && op.info().capability().read_with_if_match, "read needs an unchanged strong version");
    let count = size.div_ceil(PART);
    let threads = cloudsync_base::transfer::threads_for(size).min(count as usize).max(1);
    let reads = futures_util::stream::iter(0..count).map(|i| async move {
        let start = i * PART;
        let end = start + PART.min(size - start);
        let reader = op.reader_with(path).if_match(tag).await?;
        let stream = if end == size { reader.into_stream(start..).await? }
            else { reader.into_stream(start..end).await? };
        futures_util::pin_mut!(stream);
        let mut bytes = Vec::with_capacity((end - start) as usize);
        while let Some(piece) = stream.next().await {
            let piece = piece?;
            ensure!(piece.len() <= (end-start) as usize - bytes.len(), "storage ignored range or exceeded declared length");
            for buffer in piece { bytes.extend_from_slice(&buffer); }
        }
        ensure!(bytes.len() as u64 == end-start, "short versioned storage range");
        Ok::<_, anyhow::Error>(bytes)
    }).buffered(threads);
    futures_util::pin_mut!(reads);
    let mut digest = blake3::Hasher::new();
    while let Some(bytes) = reads.next().await {
        let bytes = bytes?;
        out.write_all(&bytes)?;
        digest.update(&bytes);
    }
    Ok(digest)
}

/// A caller owns the unpublished destination: discard it on any error.
/// Do not collect the response into a Vec or retry a partial response.
/// This is not a provider generation CAS or a stronger write/delete guarantee;
/// callers with a committed digest must still compare the returned digest.
pub(super) async fn copy(
    op: &Operator,
    path: &str,
    size: u64,
    out: &mut impl Write,
) -> Result<String> {
    Ok(copy_observed(op,path,size,out).await?.digest)
}

pub(super) struct ReadObservation{
    pub digest:String,pub strong_etag:Option<String>,pub modified:Option<String>,
}
/// Also return the strong validator observed on both sides of the same full
/// read. Diagnostic evidence only: no write or future conditional authority.
pub(super) async fn copy_observed(
    op:&Operator,path:&str,size:u64,out:&mut impl Write,
)->Result<ReadObservation>{
    copy_observed_bound(op,path,size,None,out).await
}
pub(super) async fn copy_observed_bound(
    op:&Operator,path:&str,size:u64,expected_tag:Option<&str>,out:&mut impl Write,
)->Result<ReadObservation>{
    let before = op.stat(path).await?;
    if let Some(tag)=expected_tag {
        ensure!(strong_etag(tag)&&before.etag()==Some(tag)&&op.info().capability().read_with_if_match,
            "storage no longer matches original strong version");
    }
    ensure!(
        before.is_file() && before.content_length() == size,
        "storage file length changed"
    );
    let etag = before.etag();
    let hash = if let Some(tag) = etag.filter(|tag| strong_etag(tag)
        && op.info().capability().read_with_if_match && size > 4 << 20
        && cloudsync_base::transfer::threads_for(size) > 1) {
        copy_version_ranges(op, path, size, tag, out).await?
    } else {
        let request = op.reader_with(path);
        // A missing or weak ETag is not a version binding. Retain compatibility
        // with those endpoints and rely on the same metadata/content checks as
        // before; no conditional request with a fabricated or wildcard tag.
        let reader = match etag.filter(|tag| strong_etag(tag)) {
            Some(tag) if op.info().capability().read_with_if_match => request.if_match(tag).await?,
            _ => request.await?,
        };

        // No chunk() or concurrent() here: OpenDAL's unchunked StreamingReader
        // opens a single whole-object read and passes provider buffers through.
        // The unbounded range lets us distinguish actual EOF from a longer object.
        let stream = reader.into_stream(..).await?;
        futures_util::pin_mut!(stream);
        let mut total = 0u64;
        let mut hash = blake3::Hasher::new();
        while let Some(item) = stream.next().await {
            let buffer = item?;
            total = total
                .checked_add(buffer.len() as u64)
                .context("storage read size overflow")?;
            ensure!(total <= size, "storage object read exceeds declared length");
            for chunk in buffer {
                out.write_all(&chunk)?;
                hash.update(&chunk);
            }
        }
        ensure!(total == size, "short storage object read");
        hash
    };
    let after = op.stat(path).await?;
    ensure!(
        after.is_file()
            && after.content_length() == size
            && before.last_modified() == after.last_modified()
            && etag == after.etag(),
        "storage changed during complete read"
    );
    Ok(ReadObservation{digest:hash.finalize().to_hex().to_string(),strong_etag:etag.filter(|tag|strong_etag(tag)).map(str::to_owned),modified:after.last_modified().map(|v|v.to_string())})
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::Request,
        http::{Response, StatusCode},
        Router,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, PartialEq)]
    enum Scenario {
        Exact,
        NoTag,
        Short,
        Long,
        Changed,
        Stale,
        Empty,
        WriterError,
    }

    #[derive(Debug)]
    struct Call {
        method: String,
        if_match: Option<String>,
        range: Option<String>,
    }

    fn fixture(scenario: Scenario) {
        crate::remote_store::initialize_tls();
        let payload = if scenario == Scenario::Empty {
            Vec::new()
        } else {
            (0..(3 * 1024 * 1024 + 19))
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>()
        };
        let payload = Arc::new(payload);
        let log = Arc::new(Mutex::new(Vec::<Call>::new()));
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let router = Router::new().fallback({
                let log=log.clone(); let payload=payload.clone();
                move |req: Request| {
                    let log=log.clone(); let payload=payload.clone();
                    async move {
                        let method=req.method().as_str().to_owned();
                        // Only the owned synthetic fixture path is served.
                        let mut resp=Response::builder();
                        if !matches!(req.uri().path(), "/fixture/object" | "/object") {
                            return resp.status(StatusCode::NOT_FOUND).body(Body::empty()).unwrap();
                        }
                        let if_match=req.headers().get("if-match").map(|v|v.to_str().unwrap().to_owned());
                        let range=req.headers().get("range").map(|v|v.to_str().unwrap().to_owned());
                        let gets={
                            let mut calls=log.lock().unwrap();
                            let gets=calls.iter().filter(|c|c.method=="GET").count();
                            calls.push(Call{method:method.clone(),if_match:if_match.clone(),range});
                            gets
                        };
                        // WebDAV stat uses depth-zero PROPFIND; serve one regular
                        // file with no ETag to cover compatible no-tag behavior.
                        if method=="PROPFIND" && scenario==Scenario::NoTag {
                            let xml=format!(r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/object</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getlastmodified>Sat, 26 Dec 2026 12:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,payload.len());
                            return resp.status(207).header("content-type","application/xml").body(Body::from(xml)).unwrap()
                        }
                        if method=="HEAD" {
                            let tag=if scenario==Scenario::Changed && gets>0 { "\"second\"" }else{"\"first\""};
                            return resp.status(200).header("content-length",payload.len())
                                .header("etag",tag).header("last-modified","Sat, 26 Dec 2026 12:00:00 GMT")
                                .body(Body::empty()).unwrap()
                        }
                        if method=="GET" {
                            if scenario==Scenario::Stale {
                                return resp.status(StatusCode::PRECONDITION_FAILED).body(Body::empty()).unwrap()
                            }
                            let wire=match scenario{
                                Scenario::Short=>payload[..payload.len()-1].to_vec(),
                                Scenario::Long=>{let mut b=payload.to_vec();b.push(1);b},
                                _=>payload.to_vec()
                            };
                            if scenario!=Scenario::NoTag {resp=resp.header("etag","\"first\"");}
                            return resp.status(200).header("content-length",wire.len())
                                .header("last-modified","Sat, 26 Dec 2026 12:00:00 GMT")
                                .body(Body::from(wire)).unwrap()
                        }
                        resp.status(StatusCode::METHOD_NOT_ALLOWED).body(Body::empty()).unwrap()
                    }
                }
            });
            let server=tokio::spawn(async move {axum::serve(listener,router).await.unwrap()});
            let op=if scenario==Scenario::NoTag {
                Operator::from_iter::<opendal::services::Webdav>([("endpoint",endpoint)].into_iter().map(|(k,v)|(k.into(),v))).unwrap()
            } else {
                Operator::from_iter::<opendal::services::S3>([
                    ("endpoint",endpoint),("bucket","fixture".into()),("region","us-east-1".into()),
                    ("access_key_id","local-fixture".into()),("secret_access_key","local-fixture-key".into()),
                    ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),
                    ("enable_virtual_host_style","false".into()),
                ].into_iter().map(|(k,v)|(k.into(),v))).unwrap()
            };
            let client=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
                .retry(reqwest013::retry::never())
                .connect_timeout(std::time::Duration::from_secs(5)).timeout(std::time::Duration::from_secs(20))
                .http1_only().build().unwrap();
            let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
            let op=op.with_context(opendal::OperationContext::new().with_http_transport(transport));
            let mut out=Vec::new();
            struct Failed;
            impl Write for Failed {
                fn write(&mut self,_:&[u8])->std::io::Result<usize>{Err(std::io::Error::other("synthetic output failure"))}
                fn flush(&mut self)->std::io::Result<()>{Ok(())}
            }
            let result=if scenario==Scenario::WriterError {
                copy(&op,"object",payload.len() as u64,&mut Failed).await
            }else{
                copy(&op,"object",payload.len() as u64,&mut out).await
            };
            if matches!(scenario,Scenario::Exact|Scenario::NoTag|Scenario::Empty) {
                assert_eq!(result.unwrap(),blake3::hash(&payload).to_hex().to_string());
                assert_eq!(out,*payload);
                assert_eq!(log.lock().unwrap().len(),3);
            }else{assert!(result.is_err());}
            let log=log.lock().unwrap();
            let reads=log.iter().filter(|c|c.method=="GET").collect::<Vec<_>>();
            assert_eq!(reads.len(),1,"one whole GET; no repeat after an uncertain transfer: {log:?}");
            assert_eq!(reads[0].range,None);
            assert_eq!(reads[0].if_match.as_deref(),if scenario==Scenario::NoTag {None}else{Some("\"first\"")});
            server.abort();
        });
    }

    #[test]
    fn one_request_and_exact_hash_for_multimegabyte_s3_and_webdav() {
        fixture(Scenario::Exact);
        fixture(Scenario::NoTag);
        fixture(Scenario::Empty);
    }

    #[test]
    fn complete_read_rejects_partial_overlong_changed_and_failed_output() {
        for case in [
            Scenario::Short,
            Scenario::Long,
            Scenario::Changed,
            Scenario::Stale,
            Scenario::WriterError,
        ] {
            fixture(case);
        }
    }

    #[test]
    fn only_strong_safe_etags_used_as_conditions() {
        assert!(strong_etag("\"actual-version\""));
        for value in [
            "",
            "unquoted",
            "W/\"weak\"",
            "*",
            "\"*\"",
            "\"a,b\"",
            "\"a b\"",
            "\"a\rb\"",
        ] {
            assert!(!strong_etag(value));
        }
    }
}
