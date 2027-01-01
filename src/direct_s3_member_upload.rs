//! Only immutable *body* objects may use multipart. Manifests, pointers,
//! small objects and unqualified sessions retain the one-shot PUT path.
use super::*;
use crate::remote_store::Multipart;

pub(super) fn qualify(store: &Store, largest: u64, permit_probe: bool) -> Option<Multipart> {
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
    runtime: &tokio::runtime::Runtime,
    key: &str,
    payload: Vec<u8>,
    digest: &str,
    settings: Option<Multipart>,
) -> Result<ConditionalPutOutcome> {
    upload_buffer(op,runtime,key,Buffer::from(payload),digest,settings)
}

pub(super) fn upload_buffer(op:&Operator,runtime:&tokio::runtime::Runtime,key:&str,
    payload:Buffer,digest:&str,settings:Option<Multipart>)->Result<ConditionalPutOutcome>{
    let mut expected=blake3::Hasher::new();for chunk in payload.clone(){expected.update(&chunk);}
    ensure!(expected.finalize().to_hex().as_str()==digest,"immutable member wire differs from exact plan");
    let size = payload.len() as u64;
    let plan = settings.map(|m| m.for_size(size)).transpose()?;
    let Some(plan) = plan.filter(|p| p.concurrency > 1 && size > p.part as u64) else {
        return s3_conditional_put_buffer_once_scoped(
            op,runtime,key,payload,Some(digest.to_owned()),&Condition::IfNoneMatchStar,false,
        );
    };
    // Both callers verify the staged Vec before transferring ownership here.
    // Multipart still needs its own per-request digests to verify the wire order.
    let state = Arc::new(Mutex::new(State::default()));
    let gate = Gate {
        inner: ReqwestTransport::new(shared_no_retry_http_client()?),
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
