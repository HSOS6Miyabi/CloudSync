//! Only immutable *body* objects may use multipart. Manifests, pointers,
//! small objects and unqualified sessions retain the one-shot PUT path.
use super::*;
use crate::remote_store::Multipart;

#[doc(hidden)] pub fn qualify(store: &Store, largest: u64, permit_probe: bool) -> Option<Multipart> {
    let Store::Remote {
        multipart: Some(settings),
        s3_condition_qualification,
        ..
    } = store
    else {
        return None;
    };
    let plan = settings.for_size(largest).ok()?;
    if largest <= plan.part as u64 || plan.concurrency < 2 {
        return None;
    }
    // A narrowly scoped active grant cannot start a synthetic write.
    let proved = cloudsync_transfer_io::wait(s3_condition_qualification.lock()).multipart == Some(true);
    if proved || (permit_probe && store.supports_direct_s3_conditional_publish(None, largest)) {
        Some(*settings)
    } else {
        None
    }
}

#[derive(Default)]
struct State {
    started: bool,
    id: Option<String>,
    parts: BTreeSet<usize>,
    finished: BTreeSet<usize>,
    complete: Option<u16>,
    closing: bool,
    aborted: bool,
}

struct Gate {
    inner: ReqwestTransport,
    op: Operator,
    key: String,
    digests: Vec<(usize, blake3::Hash)>,
    state: Arc<Mutex<State>>,
}

enum Step {
    Start,
    Data(usize),
    Complete,
    Abort,
}
fn refuse() -> opendal::Error {
    transport_err("immutable multipart request differs from authorized plan")
}

impl Gate {
    fn check(&self, req: &http::Request<Buffer>) -> opendal::Result<Step> {
        use http::Method;
        let h = req.headers();
        if !verify_dedicated_s3_request_target(&self.op, &self.key, req.uri(), false)
            || unique_header(h, header::PROXY_AUTHORIZATION)?.is_some()
            || unique_header(h, header::AUTHORIZATION)?
                .is_none_or(|v| !v.starts_with("AWS4-HMAC-SHA256 "))
            || unique_header(h, header::IF_MATCH)?.is_some()
        {
            return Err(refuse());
        }
        let query = req.uri().query().ok_or_else(refuse)?;
        let mut state = self.state.lock().map_err(|_| refuse())?;
        if state.aborted || state.closing {
            return Err(refuse());
        }
        if req.method() == Method::POST && matches!(query, "uploads" | "uploads=") && !state.started
        {
            state.started = true;
            return Ok(Step::Start);
        }
        if !state.started {
            return Err(refuse());
        }
        let mut id = None;
        let mut number = None;
        for kv in query.split('&') {
            match kv.split_once('=') {
                Some(("uploadId", v)) if id.is_none() && !v.is_empty() => id = Some(v),
                Some(("partNumber", v)) if number.is_none() => {
                    number = Some(v.parse::<usize>().map_err(|_| refuse())?)
                }
                _ => return Err(refuse()),
            }
        }
        let id = id.ok_or_else(refuse)?;
        if state.id.get_or_insert_with(|| id.to_owned()) != id {
            return Err(refuse());
        }
        match (req.method(), number) {
            (&Method::PUT, Some(n)) if n > 0 && n <= self.digests.len() => {
                let (len, digest) = self.digests[n - 1];
                if req.body().len() != len || !state.parts.insert(n) {
                    return Err(refuse());
                }
                drop(state);
                let mut b = blake3::Hasher::new();
                for chunk in req.body().clone() {
                    b.update(&chunk);
                }
                if b.finalize() != digest {
                    return Err(refuse());
                }
                Ok(Step::Data(n))
            }
            (&Method::POST, None)
                if state.finished.len() == self.digests.len()
                    && unique_header(h, header::IF_NONE_MATCH)? == Some("*") =>
            {
                state.closing = true;
                Ok(Step::Complete)
            }
            (&Method::DELETE, None) => {
                state.aborted = true;
                Ok(Step::Abort)
            }
            _ => Err(refuse()),
        }
    }
}

impl HttpTransport for Gate {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if req.extensions().get::<opendal::HttpRedirect>().is_some(){return Err(transport_err("cached S3 redirect target refused"))}
        let step = self.check(&req)?;
        let response = self
            .inner
            .fetch(req)
            .await
            .map_err(|_| transport_err("immutable multipart transfer failed"))?;
        let mut state = self.state.lock().map_err(|_| refuse())?;
        match step {
            Step::Data(n) if response.status().is_success() => {
                if !unique_header(response.headers(), header::ETAG)?
                    .is_some_and(s3_preview_strong_etag)
                {
                    return Err(refuse());
                }
                state.finished.insert(n);
            }
            Step::Complete => state.complete = Some(response.status().as_u16()),
            _ => (),
        }
        Ok(response)
    }
}

pub(super) fn upload(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    key: &str,
    payload: Vec<u8>,
    digest: &str,
    settings: Option<Multipart>,
) -> Result<ConditionalPutOutcome> {
    upload_buffer(op,security,runtime,key,Buffer::from(payload),digest,settings)
}

pub(super) fn upload_buffer(op:&Operator,security:ConnectionSecurity,runtime:&tokio::runtime::Runtime,key:&str,
    payload:Buffer,digest:&str,settings:Option<Multipart>)->Result<ConditionalPutOutcome>{
    let size = payload.len() as u64;
    let plan = settings.map(|m| m.for_size(size)).transpose()?;
    let Some(plan) = plan.filter(|p| p.concurrency > 1 && size > p.part as u64) else {
        // The one-shot HTTP gate independently hashes the actual immutable
        // request Buffer against this exact admitted digest *before* fetch.
        // A separate full-Buffer pass here would verify the same bytes twice;
        // a mismatch at the gate is PutNotApplied with zero sent requests.
        return s3_conditional_put_buffer_once_scoped(
            op,security,runtime,key,payload,Some(digest.to_owned()),&Condition::IfNoneMatchStar,false,
        );
    };
    // Multipart has no single full-body HTTP request. Qualify the complete
    // member before starting a multipart upload, then independently verify
    // the exact ordered per-request parts. Do not weaken this preflight.
    let mut expected=blake3::Hasher::new();for chunk in payload.clone(){expected.update(&chunk);}
    ensure!(expected.finalize().to_hex().as_str()==digest,"immutable member wire differs from exact plan");
    let state = Arc::new(Mutex::new(State::default()));
    let gate = Gate {
        inner: ReqwestTransport::new(shared_no_retry_http_client(security)?),
        op: op.clone(),
        key: key.into(),
        state: state.clone(),
        digests:(0..payload.len()).step_by(plan.part).map(|start|{
            let end=(start+plan.part).min(payload.len());
            let mut h=blake3::Hasher::new();for chunk in payload.slice(start..end){h.update(&chunk);}
            (end-start,h.finalize())
        }).collect(),
    };
    let isolated = op
        .clone()
        .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
    let result = cloudsync_transfer_io::wait_on(runtime, async {
        let mut writer = isolated
            .writer_with(key)
            .if_not_exists(true)
            .chunk(plan.part)
            .concurrent(plan.concurrency)
            .await?;
        for start in (0..payload.len()).step_by(plan.part) {
            let end = (start + plan.part).min(payload.len());
            if let Err(e) = writer.write(payload.slice(start..end)).await {
                let _ = writer.abort().await;
                return Err(e);
            }
        }
        writer.close().await
    });
    let status = state
        .lock()
        .map_err(|_| anyhow::anyhow!("member receipt unavailable"))?
        .complete;
    match (result, status) {
        (Ok(metadata), Some(s @ (200 | 201))) => {
            let tag = metadata
                .etag()
                .filter(|tag| s3_preview_strong_etag(tag))
                .context("missing member ETag")?;
            Ok(ConditionalPutOutcome::Committed {
                status: s,
                etag: tag.into(),
            })
        }
        (Err(_), Some(status @ (409 | 412))) => {
            Ok(ConditionalPutOutcome::PreconditionFailed { status })
        }
        _ => bail!("unconfirmed immutable multipart submission; retain publication intent"),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::{to_bytes,Body},extract::Request,http::{Method,Response},Router};
    use std::collections::HashMap;
    struct Seen { method:Method, query:Option<String>, path:String, bytes:usize, b3:blake3::Hash,
        if_none_match:Option<String>, content_md5:bool, payload_signature:Option<String> }
    async fn oracle(seen:Arc<Mutex<Vec<Seen>>>,request:Request)->Response<Body>{
        let (parts,body)=request.into_parts();
        let body=to_bytes(body,6*1024*1024).await.expect("bounded owned fixture request");
        let query=parts.uri.query().map(str::to_owned);
        let path=parts.uri.path().to_owned();
        let if_none_match=parts.headers.get("if-none-match").and_then(|v|v.to_str().ok()).map(str::to_owned);
        let payload_signature=parts.headers.get("x-amz-content-sha256").and_then(|v|v.to_str().ok()).map(str::to_owned);
        assert!(parts.headers.get("authorization").and_then(|v|v.to_str().ok()).is_some_and(|v|v.starts_with("AWS4-HMAC-SHA256 ")));
        seen.lock().unwrap().push(Seen{method:parts.method.clone(),query:query.clone(),path:path.clone(),bytes:body.len(),b3:blake3::hash(&body),
            if_none_match:if_none_match.clone(),content_md5:parts.headers.contains_key("content-md5"),payload_signature});
        let response=Response::builder().status(200);
        if parts.method==Method::PUT&&query.is_none(){
            assert_eq!(if_none_match.as_deref(),Some("*"));
            return response.header("etag","\"fixture-one-shot\"").body(Body::empty()).unwrap();
        }
        if parts.method==Method::POST&&query.as_deref().is_some_and(|q|matches!(q,"uploads"|"uploads=")){
            return response.header("content-type","application/xml").body(Body::from(
                "<InitiateMultipartUploadResult><Bucket>fixture</Bucket><Key>route/data-split/fixture-multipart/member</Key><UploadId>fixture-id</UploadId></InitiateMultipartUploadResult>" )).unwrap();
        }
        if parts.method==Method::PUT&&query.as_deref().is_some_and(|q|q.contains("uploadId=fixture-id")){
            let n=query.as_deref().unwrap().split('&').find_map(|v|v.strip_prefix("partNumber=")).expect("fixture part number");
            return response.header("etag",format!("\"fixture-part-{n}\"")).body(Body::empty()).unwrap();
        }
        if parts.method==Method::POST&&query.as_deref()==Some("uploadId=fixture-id"){
            assert_eq!(if_none_match.as_deref(),Some("*"));
            return response.header("content-type","application/xml").body(Body::from(
                "<CompleteMultipartUploadResult><Bucket>fixture</Bucket><Key>route/data-split/fixture-multipart/member</Key><ETag>\"fixture-multipart\"</ETag></CompleteMultipartUploadResult>" )).unwrap();
        }
        Response::builder().status(400).body(Body::empty()).unwrap()
    }

    #[test]
    fn immutable_member_one_shot_wrong_b3_never_sends_and_multipart_keeps_preflight()->Result<()>{
        crate::remote_store::initialize_tls();
        let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let listener=runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let endpoint=format!("http://{}",listener.local_addr()?);
        let seen=Arc::new(Mutex::new(Vec::<Seen>::new()));let state=seen.clone();
        runtime.spawn(async move{axum::serve(listener,Router::new().fallback(move|request|oracle(state.clone(),request))).await.unwrap()});
        let op={let _entered=runtime.enter();Operator::from_iter::<opendal::services::S3>([
            ("endpoint",endpoint.as_str()),("bucket","fixture"),("root","/route/"),("region","us-east-1"),
            ("access_key_id","fixture-access"),("secret_access_key","fixture-secret"),("disable_config_load","true"),
            ("disable_ec2_metadata","true"),("enable_virtual_host_style","false"),
        ].into_iter().map(|(k,v)|(k.into(),v.into())))?};
        let key="data-split/fixture-one-shot/member";
        let raw=b"owned immutable fixture body";
        let payload=Buffer::from(raw.to_vec());
        let digest=blake3::hash(raw).to_hex().to_string();
        let failure=upload_buffer(&op,ConnectionSecurity::default(),&runtime,key,payload.clone(),&"0".repeat(64),None).unwrap_err();
        assert!(failure.is::<PutNotApplied>(),"wrong body must fail at actual one-shot transport gate before fetch");
        assert!(seen.lock().unwrap().is_empty(),"wrong B3 sent request bytes to owned origin");
        assert!(matches!(upload_buffer(&op,ConnectionSecurity::default(),&runtime,key,payload,&digest,None)?,ConditionalPutOutcome::Committed{..}));
        {let requests=seen.lock().unwrap();assert_eq!(requests.len(),1);let r=&requests[0];
            assert_eq!(r.method,Method::PUT);assert_eq!(r.query,None);assert_eq!(r.path,"/fixture/route/data-split/fixture-one-shot/member");
            assert_eq!(r.bytes,raw.len());assert_eq!(r.b3,blake3::hash(raw));assert_eq!(r.if_none_match.as_deref(),Some("*"));
            assert!(!r.content_md5);assert_eq!(r.payload_signature.as_deref(),Some("UNSIGNED-PAYLOAD"));}
        let mut options=HashMap::from([("multipart_part_mib".into(),"5".into()),("multipart_concurrency".into(),"2".into())]);
        let settings=Multipart::from_options(&mut options)?;
        let bytes=vec![0x57;5*1024*1024+17];let expected=blake3::hash(&bytes).to_hex().to_string();
        let plan=settings.for_size(bytes.len() as u64)?;assert!(plan.concurrency>1&&bytes.len()>plan.part);
        let key="data-split/fixture-multipart/member";
        let lengths:Vec<_>=bytes.chunks(plan.part).map(|p|(p.len(),blake3::hash(p))).collect();
        let payload=Buffer::from(bytes);
        let failure=upload_buffer(&op,ConnectionSecurity::default(),&runtime,key,payload.clone(),&"0".repeat(64),Some(settings)).unwrap_err();
        assert!(failure.to_string().contains("immutable member wire differs"));
        assert_eq!(seen.lock().unwrap().len(),1,"multipart wrong whole digest must be rejected before initiation");
        // Independently exercise the actual multipart HTTP gate: a body of
        // exactly the declared part length but wrong B3 must not reach the
        // fixture origin even after a synthetic admitted start witness.
        let gate=Gate{inner:ReqwestTransport::new(shared_no_retry_http_client(ConnectionSecurity::default())?),op:op.clone(),key:key.into(),
            digests:vec![(4,blake3::hash(b"good"))],state:Arc::new(Mutex::new(State{started:true,..State::default()}))};
        let request=http::Request::builder().method(http::Method::PUT)
            .uri(format!("{endpoint}/fixture/route/{key}?uploadId=fixture-id&partNumber=1"))
            .header("authorization","AWS4-HMAC-SHA256 synthetic-fixture-only")
            .body(Buffer::from(b"evil".to_vec()))?;
        assert!(runtime.block_on(gate.fetch(request)).is_err());
        assert_eq!(seen.lock().unwrap().len(),1,"multipart bad part must never enter the actual transport");
        assert!(matches!(upload_buffer(&op,ConnectionSecurity::default(),&runtime,key,payload,&expected,Some(settings))?,ConditionalPutOutcome::Committed{..}));
        {let requests=seen.lock().unwrap();assert_eq!(requests.len(),lengths.len()+3);
            assert_eq!(requests[1].method,Method::POST);assert!(requests[1].query.as_deref().is_some_and(|q|matches!(q,"uploads"|"uploads=")));
            for r in requests.iter().filter(|r|r.query.as_deref().is_some_and(|q|q.contains("partNumber="))){
                let n:usize=r.query.as_deref().unwrap().split('&').find_map(|v|v.strip_prefix("partNumber=")).unwrap().parse()?;
                assert_eq!((r.bytes,r.b3),lengths[n-1]);assert!(!r.content_md5);
            }
            let complete=requests.last().unwrap();assert_eq!(complete.method,Method::POST);assert_eq!(complete.query.as_deref(),Some("uploadId=fixture-id"));assert_eq!(complete.if_none_match.as_deref(),Some("*"));}
        Ok(())
    }
}
