//! A WPS block session has one receipt writer and one merge. Only disjoint
//! numbered parts may be in flight together, after the writer arms the batch.
use super::*;

pub(super) struct Session<'a> {
    pub owner: &'a WpsClient,
    pub key: &'a str,
    pub store: &'a str,
    pub upload_id: &'a str,
}

pub(super) struct Source {
    pub input: cloudsync_transfer_io::file::Source,
    pub md5: [u8; 16],
    pub blake3: blake3::Hash,
}

// Keep control cookies scoped to control requests. Each signed storage URL
// gets an independently validated TLS authority and pinned DNS answer.
fn strict_http(policy:ConnectionSecurity) -> reqwest::ClientBuilder {
    reqwest12_builder(policy).no_proxy().connect_timeout(Duration::from_secs(15))
}

async fn storage_http(owner: &WpsClient, raw: &str) -> Result<reqwest::Client> {
    owner.require_current_connection_policy()?;
    let mut builder = strict_http(owner.connection_security).timeout(Duration::from_secs(300)).user_agent(DEFAULT_UA);
    if !owner.is_owned_loopback_fixture() {
        seed_only_dynamic_check(!raw.is_empty() && raw.len() <= 16384, SeedOnlyStorageFault::UrlUnqualified)?;
        let host = seed_only_storage_host(raw).map_err(|_| SeedOnlyStorageFault::UrlUnqualified)?;
        let addresses = tokio::time::timeout(Duration::from_secs(15), tokio::net::lookup_host((host.as_str(),443)))
            .await.ok().and_then(Result::ok).ok_or(SeedOnlyStorageFault::AddressUnqualified)?
            .take(33).collect::<Vec<_>>();
        builder = builder.resolve_to_addrs(&host, &seed_only_provider_public_addresses(&addresses)?);
    }
    builder.build().map_err(seed_only_dynamic_transport_error)
}

async fn response_bytes(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let size = WpsClient::parse_single_content_length(response.headers(), "WPS response")?;
    ensure!(size.is_none_or(|n| n<=SEED_ONLY_MAX_METADATA_BYTES),"WPS response exceeds bound");
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| anyhow!("WPS response read failed"))? {
        ensure!(data.len().saturating_add(chunk.len()) as u64 <= SEED_ONLY_MAX_METADATA_BYTES,
            "WPS response exceeds bound");
        data.extend_from_slice(&chunk);
    }
    ensure!(size.is_none_or(|n| n==data.len() as u64),"WPS response length differs");
    Ok(data)
}

fn receipt(ticket: &Value, part: u64, md5_hex: &str, status: u16, headers: &reqwest::header::HeaderMap) -> Result<Value> {
    block_response_status(ticket, status)?;
    let etag = headers.get("etag").and_then(|v| v.to_str().ok()).map(normalize_etag)
        .context("WPS block part ETag absent")?;
    ensure!(!etag.is_empty() && etag.len() <= 8192, "WPS block ETag invalid");
    Ok(json!({"part_number":part,"etag":etag,"md5":md5_hex}))
}

impl Session<'_> {
    // Keep the ticket's numbered-part identity and MD5/length contract in
    // one place. The serial stream and buffered window intentionally retain
    // different transport/proof paths: a stream must prove the bytes it
    // actually read; a window already owns immutable, prehashed bytes.
    fn part_ticket_body(&self, part: u64, len: u64, md5_hex: &str) -> Value {
        json!({
            "key":self.key,"store":self.store,"upload_id":self.upload_id,"part_number":part,
            "md5":md5_hex,"part_size":len
        })
    }

    pub fn put(
        &self,
        part: u64,
        len: u64,
        source: Source,
        display: Option<(u64, u64, &TransferProgress)>,
        before_body: impl FnOnce() -> Result<()>,
    ) -> Result<Value> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let Source { input, md5: digest, blake3: expected_hash } = source;
        let md5_hex = hex(&digest);
        let md5_b64 = STANDARD.encode(digest);
        let ticket = self.owner.upload_control_once(
            Method::PUT,
            "/api/v5/files/upload/block",
            &self.part_ticket_body(part, len, &md5_hex),
            Some(&md5_hex),
        )?;
        let ticket = block_payload(&ticket, &["url", "method", "request", "response"])?;
        let request = block_storage_request(
            self.owner,
            self.upload_id,
            Some(part),
            ticket,
            Some(self.store),
            "PUT",
            len,
            &md5_b64,
            false,
        )
        .map_err(|e| UploadFault::upstream("part-ticket", e))?;
        let proof = Arc::new(Mutex::new(BlockPartProof {
            bytes: 0, md5: protocol_digest::Md5::new(), failed: false,
        }));
        let evidence=proof.clone();
        let actual_hash=Arc::new(Mutex::new(blake3::Hasher::new()));
        let hash_evidence=actual_hash.clone();
        let meter=cloudsync_transfer_io::PartProgress::new(1);
        let events=meter.clone();
        let body=reqwest::Body::wrap_stream(input.stream(len,move|bytes,end|{
            let mut state=evidence.lock().map_err(|_|std::io::Error::other("WPS block proof unavailable"))?;
            state.md5.update(bytes);
            hash_evidence.lock().map_err(|_|std::io::Error::other("WPS part hash unavailable"))?.update(bytes);
            state.bytes=end;
            events.advance(0,end);
            Ok(())
        }));
        // The caller durably arms this attempt before the first body byte can
        // leave the process. Do not move this after send() or replace it with
        // progress: offered bytes are not a storage acknowledgement.
        before_body()?;
        let response = cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?,meter.observe(async move { request.body(body).send().await },|done|{
            if let Some((size,base,cb))=display { cb(base+done,size); }
        })).map(cloudsync_transfer_io::http::Response::from).map_err(|e| {
            let sent = proof.lock().unwrap_or_else(|e| e.into_inner()).bytes;
            UploadFault::transport_at("part-send", e, Some((sent,len)))
        })?;
        if !response.status().is_success() {
            return Err(UploadFault::storage("part-send", response).into());
        }
        ensure!(proof.try_lock().is_ok_and(|p| !p.failed && p.bytes == len
            && hex(&p.md5.clone().finalize()) == md5_hex)
            && actual_hash.try_lock().is_ok_and(|h|h.finalize()==expected_hash), "WPS block actual part bytes differ");
        // A successful HTTP status is insufficient until the actual source
        // length/digest, part receipt and complete bounded response agree.
        let result=receipt(ticket,part,&md5_hex,response.status().as_u16(),response.headers())?;
        read_seed_only_storage_response(response).map_err(|_|anyhow!("WPS block response unverified"))?;
        Ok(result)
    }

    async fn put_buffer(
        &self, control: &reqwest::Client, part: u64, index: usize,
        data: bytes::Bytes, progress: &cloudsync_transfer_io::PartProgress,
    ) -> Result<(u64,Value)> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let len = data.len() as u64;
        let digest = protocol_digest::Md5::digest(&data);
        let md5_hex = hex(&digest);
        let md5_b64 = STANDARD.encode(digest);
        let origin = self.owner.ordinary_control_origin()?;
        let response = control.put(format!("{origin}/api/v5/files/upload/block"))
            .timeout(Duration::from_secs(90))
            .header(COOKIE, self.owner.cookie_header()).header(ACCEPT, "application/json")
            .header(USER_AGENT, &self.owner.user_agent).header(ORIGIN,"https://365.kdocs.cn")
            .header(REFERER, "https://365.kdocs.cn/").header("X-Content-MD5",&md5_hex)
            .json(&self.part_ticket_body(part, len, &md5_hex)).send()
            .await.map_err(|e| UploadFault::transport("part-ticket",e))?;
        let http=response.status().as_u16();
        let body=response_bytes(response).await;
        if http!=200 {
            let problem = body.ok().and_then(|b|serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
            return Err(UploadFault::control("part-ticket",http,&problem).into());
        }
        let ticket: Value=serde_json::from_slice(&body?).map_err(|_|anyhow!("WPS block control response invalid"))?;
        if !ticket.is_object() || !ticket.get("result").is_none_or(|v| v.is_object()||v.as_str()==Some("ok")) {
            return Err(UploadFault::control("part-ticket",http,&ticket).into());
        }
        let ticket = block_payload(&ticket, &["url","method","request","response"])?;
        let (url, headers) = block_storage_ticket(self.owner, self.upload_id, Some(part), ticket,
            Some(self.store), "PUT", len, &md5_b64, false)
            .map_err(|e| UploadFault::upstream("part-ticket",e))?;
        let http = storage_http(self.owner, url).await.map_err(|e| UploadFault::upstream("part-ticket",e))?;
        let mut request = http.put(url);
        if !headers.iter().any(|(name,_)| name.eq_ignore_ascii_case("content-length")) {
            request = request.header(CONTENT_LENGTH, len);
        }
        for (name,value) in headers { request=request.header(name,value); }
        // The immutable bytes that were hashed are polled directly by hyper.
        // No blocking body-pump channel can mask an early storage 409.
        use futures_util::StreamExt;
        let offered = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let attempt=offered.clone();
        let body = reqwest::Body::wrap_stream(progress.body(index, data).inspect(move|result| {
            if let Ok(bytes)=result { attempt.fetch_add(bytes.len() as u64,std::sync::atomic::Ordering::Release); }
        }));
        let mut response = request.body(body).send().await.map_err(|e| UploadFault::transport("part-send",e))?;
        let status = response.status();
        if !status.is_success() {
            let mut sample = Vec::new();
            while sample.len()<32768 {
                let Ok(Some(chunk))=response.chunk().await else {break};
                sample.extend_from_slice(&chunk[..chunk.len().min(32768-sample.len())]);
            }
            return Err(UploadFault::storage_bytes("part-send",status.as_u16(),&sample).into());
        }
        ensure!(offered.load(std::sync::atomic::Ordering::Acquire)==len,
            "WPS block accepted before all part bytes were offered");
        let result=receipt(ticket,part,&md5_hex,status.as_u16(),response.headers())?;
        response_bytes(response).await?;
        Ok((len,result))
    }

    pub fn send_window(
        &self,
        first: u64,
        offset: u64,
        total: u64,
        bodies: Vec<Vec<u8>>,
        progress: Option<&TransferProgress>,
    ) -> Result<Vec<(u64, Value)>> {
        self.owner.require_current_connection_policy()?;
        let parts: Vec<bytes::Bytes> = bodies.into_iter().map(bytes::Bytes::from).collect();
        let meter = cloudsync_transfer_io::PartProgress::new(parts.len());
        let run = async {
            let control = strict_http(self.owner.connection_security).build().context("WPS block control transport unavailable")?;
            let send = |index: usize| self.put_buffer(&control, first + index as u64,
                index, parts[index].clone(), &meter);
            let mut rows = futures_util::future::join_all((0..parts.len()).map(send)).await;
            if rows.len() < 2 { return rows.into_iter().collect(); }
            // A storage 409 for an individual part is distinct from a conflict
            // creating, merging or committing an object. Join *all* peers before
            // sending any more bytes. A timeout, lost response, ticket rejection
            // or different error anywhere in the batch forbids this recovery.
            let rejected = |e: &anyhow::Error| {
                e.downcast_ref::<UploadFault>().is_some_and(|f| {
                    f.stage == "part-send" && f.http == 409
                        && matches!(f.reason, "part-conflict" | "storage-rejected")
                })
            };
            if let Some(i) = rows.iter().position(|r| r.as_ref().is_err_and(|e| !rejected(e))) {
                return Err(rows.swap_remove(i).unwrap_err());
            }
            if rows.iter().any(Result::is_err) {
                self.owner.note_block_contention(rows.iter().filter(|row| row.is_err()).count());
                #[cfg(debug_assertions)]
                if std::env::var_os("CLOUDSYNC_DEBUG_EXE_PROBE").is_some() {
                    let count = rows.iter().filter(|r| r.is_err()).count();
                    println!("EXE-PROBE conflict=409 refused={count} peers={} retry=serial", rows.len());
                }
                for (index, row) in rows.iter_mut().enumerate() {
                    if row.is_err() {
                        // New ticket, same upload ID, number and immutable bytes.
                        // One attempt only. A second rejection stops before merge.
                        *row = Ok(send(index).await.inspect_err(|e| {
                            if rejected(e) { self.owner.note_block_contention(1); }
                        })?);
                    }
                }
            }
            rows.into_iter().collect()
        };
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?,meter.observe(run, |done| {
            if let Some(cb)=progress { cb(offset.saturating_add(done).min(total),total); }
        }))
    }
}
