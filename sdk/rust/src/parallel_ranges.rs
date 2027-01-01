//! One ordinary, read-only storage ticket, shared by the bounded async
//! requests for this file. The host checks the full digest or revision.
use super::*;

pub struct RangeSession {
    url: String,
    user_agent: String,
    http: reqwest::Client,
    size: u64,
}

#[derive(Debug)]
pub struct RangePressure;
impl std::fmt::Display for RangePressure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WPS range transport interrupted")
    }
}
impl std::error::Error for RangePressure {}

impl WpsClient {
    /// This raw storage session is for ordinary untransformed files only.
    /// Transformed content requires its own stored/logical mapping; treating
    /// a ciphertext or compressed byte offset as a logical offset corrupts reads.
    pub fn range_session(&self, group: i64, id: i64, size: u64) -> Result<RangeSession> {
        require_group_file(group, id)?;
        ensure!(!self.seed_only_ephemeral && !self.transform_active() && size>0, "invalid WPS range session");
        self.build_range_session(group, id, size)
    }

    /// Per-path variant for workspaces where `transform_rules` only affect a
    /// subset of folders. Plain files outside any transformed rule can still
    /// use concurrent HTTP Range requests while transformed files stay denied.
    pub fn range_session_for_path(&self, group: i64, id: i64, relative_path: &str, size: u64) -> Result<RangeSession> {
        require_group_file(group, id)?;
        let transform = self.select_transform_for_path(Some(relative_path))?;
        ensure!(!self.seed_only_ephemeral && transform.is_none() && size>0, "invalid WPS range session");
        self.build_range_session(group, id, size)
    }

    fn build_range_session(&self, group: i64, id: i64, size: u64) -> Result<RangeSession> {
        let url=self.get_download_url(group,id)?;
        self.enforce_owned_fixture_url(&url)?;
        // A ticket is scoped to its exact storage request. No automatic retry
        // or redirect: the caller owns the new-attempt/revision checks.
        let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120)).build().context("WPS range client unavailable")?;
        Ok(RangeSession {url,user_agent:self.user_agent.clone(),http,size})
    }
}

fn transport(e: reqwest::Error) -> anyhow::Error {
    if e.is_timeout() || e.is_body() { RangePressure.into() }
    else { anyhow!("WPS storage range request failed") }
}

impl RangeSession {
    pub async fn read(&self, offset:u64, len:usize) -> Result<Vec<u8>> {
        self.read_observed(offset,len,|_|{}).await
    }

    /// Report only the body of a range whose 206 headers match our request.
    /// Observation is the received prefix of this range, not a verified
    /// object or a persisted write. An incomplete response still fails and
    /// must not be committed; the host verifies its full digest or revision.
    pub async fn read_observed(&self, offset:u64, len:usize, mut observe:impl FnMut(usize)) -> Result<Vec<u8>> {
        ensure!((1..=4*1024*1024).contains(&len),"invalid WPS range length");
        let end = offset.checked_add(len as u64).filter(|&n| n<=self.size)
            .context("WPS range outside object")?;
        let mut response=self.http.get(&self.url).header(USER_AGENT,&self.user_agent)
            .header(REFERER,"https://drive.wps.cn/").header(ACCEPT,"application/octet-stream")
            .header(RANGE,format!("bytes={offset}-{}",end-1)).send().await.map_err(transport)?;
        match response.status().as_u16() {
            206 => (),
            // Never splice a full-body response into an offset window. The
            // caller may choose a separate checked fallback, not this session.
            200 => return Err(RangeIgnored.into()),
            408|429|502|503|504 => return Err(RangePressure.into()),
            status => bail!("WPS range rejected with HTTP {status}"),
        }
        let headers=response.headers();
        let mut ranges=headers.get_all(CONTENT_RANGE).iter();
        let value=ranges.next().and_then(|v|v.to_str().ok()).context("WPS Content-Range missing")?;
        let (start, stop, total)=parse_content_range(value).map_err(|_|anyhow!("WPS Content-Range invalid"))?;
        ensure!(ranges.next().is_none() && start==offset && stop.checked_add(1)==Some(end) && total==Some(self.size),
            "WPS 206 range differs from request");
        ensure!(WpsClient::parse_single_content_length(headers,"WPS 206")?.is_none_or(|n|n==len as u64)
            && headers.get_all(reqwest::header::CONTENT_ENCODING).iter().all(|e|e=="identity"),
            "WPS range length or encoding differs");
        let mut data=Vec::with_capacity(len);
        while let Some(chunk)=response.chunk().await.map_err(transport)? {
            ensure!(chunk.len()<=len-data.len(),"WPS 206 body too long");
            data.extend_from_slice(&chunk);
            if !chunk.is_empty() { observe(data.len()); }
        }
        ensure!(data.len()==len,"WPS 206 body too short");
        Ok(data)
    }
}
