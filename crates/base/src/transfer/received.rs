//! Received parts, checked before they are used.
use crate::model::{digest,Chunk};
use anyhow::{ensure,Result};
use cloudsync_transfer_io::{connection_security::ConnectionSecurity,http::Response,http_security::send_read12};
use reqwest::Client as Http;

pub fn bounded_chunk(r:Response,c:&Chunk)->Result<Vec<u8>>{
    use std::io::Read;
    let compressed=r.headers().get("x-cloudsync-encoding").is_some_and(|v|v=="zstd");
    let mut b=Vec::new();r.take(c.len as u64+1).read_to_end(&mut b)?;
    ensure!(b.len()<=c.len as usize,"chunk response too large");
    if compressed{b=zstd::bulk::decompress(&b,c.len as usize)?;}
    ensure!(b.len()==c.len as usize&&digest(&b)==c.hash,"chunk verification failed");Ok(b)
}
// The native wire's generic reads may follow explicitly qualified redirects;
// mutations must be sent once, and a 3xx/upgrade is never an acknowledgement.
pub fn native_terminal_response(response:Response)->Result<Response>{
    let status=response.status();
    ensure!(status.is_success()||status.is_client_error()||status.is_server_error(),
        "Native server response did not reach a terminal request status");
    Ok(response)
}
pub fn native_http_read(http:&Http,request:reqwest::RequestBuilder,security:ConnectionSecurity)->Result<Response>{
    let response=cloudsync_transfer_io::wait(send_read12(http,request.build()?,security,&[]))?;
    native_terminal_response(response.into())
}
pub async fn range_part(
    session: &wps365_sdk::client::RangeSession, at: u64, len: usize,
    observe: impl FnMut(usize),
) -> Result<Vec<u8>> {
    session.read_observed(at,len,observe).await.map_err(|e| {
        if e.is::<wps365_sdk::client::RangePressure>() {
            super::backoff::NetworkPressure.into()
        } else { e }
    })
}
