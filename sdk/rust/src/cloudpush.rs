//! Native cloudpush TCP handshake recovered from an admin Wireshark capture
//! (2026-12-22). Connector discovery and Auth replay are live-verified.
//! Business frames after Auth are encrypted with connector EncryptInfo keys;
//! when the server omits EncryptInfo those frames remain to be wired in.

use super::WpsClient;
use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct CloudPushAuthProbe {
    pub protocol: String,
    pub endpoint: String,
    pub result: String,
    pub auth_bytes: usize,
    pub encryption_algorithm: Option<i64>,
    pub encryption_key_hex_len: usize,
    pub encryption_iv_hex_len: usize,
}

fn varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 { b |= 0x80; }
        out.push(b);
        if n == 0 { break; }
    }
}

fn compact_string(out: &mut Vec<u8>, field: u8, value: &str) {
    out.push(0x18); // field delta 1, BINARY
    varint(value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
    let _ = field;
}

fn frame(msg_type: u32, msg_id: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(25 + body.len());
    out.extend_from_slice(&0x4b837900u32.to_le_bytes());
    out.extend_from_slice(&3u16.to_le_bytes());
    out.extend_from_slice(&25u16.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.push(1); // intranet flag observed on native TCP v3 frames
    out.extend_from_slice(body);
    out
}

fn auth_body(token: &str) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let device_id = b64.encode("0".repeat(32));
    let device_name = b64.encode("WVM");
    let roaming = b64.encode("UUID-00000000-0000-0000-0000-000000000000");
    let mut out = Vec::with_capacity(256);
    for value in ["", &"0".repeat(32), "wps-office", "pc", "00051.00000720", "12.1.0.20784", token] {
        compact_string(&mut out, 0, value);
    }
    out.push(0x1b); // field 8: empty map (extend)
    out.push(0x00);
    for value in [device_id.as_str(), device_name.as_str(), roaming.as_str()] {
        compact_string(&mut out, 0, value);
    }
    out.push(0x00); // STOP
    out
}

#[allow(dead_code)]
fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let b = *data.get(*pos).context("truncated compact varint")?;
        *pos += 1;
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 { return Ok(value); }
        shift += 7;
        if shift > 63 { bail!("compact varint too long"); }
    }
}

/// Extract the final short string field (the server's auth result). Native
/// success body is field1 map + field2 string "OK"; failures use the same
/// field2 position ("Client uid check fail", ...).
fn response_result(body: &[u8]) -> Option<String> {
    let mut found = None;
    for i in 0..body.len().saturating_sub(3) {
        if body[i] == 0x18 {
            let len = body[i + 1] as usize;
            if len > 0 && len <= 64 && i + 2 + len < body.len() && body[i + 2 + len] == 0 {
                if let Ok(text) = std::str::from_utf8(&body[i + 2..i + 2 + len]) {
                    if text.bytes().all(|b| b.is_ascii_graphic() || b == b' ') { found = Some(text.to_owned()); }
                }
            }
        }
    }
    found
}

// Preserve the socket's idle timeout across fragmented frames.
async fn timed<T>(op: impl std::future::Future<Output=std::io::Result<T>>) -> std::io::Result<T> {
    tokio::time::timeout(Duration::from_secs(8), op).await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

async fn read_frame_bytes(stream: &mut TcpStream, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = timed(stream.read(buf)).await?;
        if n == 0 { return Err(std::io::ErrorKind::UnexpectedEof.into()); }
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Connect to native cloudpush, send the recovered Auth request with a fresh
/// connector token and return the server's unencrypted Auth acknowledgement.
pub fn auth_probe(client: &WpsClient, protocol: &str) -> Result<CloudPushAuthProbe> {
    ensure_tcp(protocol)?;
    let connector = client.cloudpush_connector(protocol)?;
    let token = connector.get("Token").and_then(Value::as_str).context("connector response missing Token")?;
    let addr_text = connector.get("Connectors").and_then(Value::as_array).and_then(|items| items.iter().find_map(|item| {
        if item.get("Protocol").and_then(Value::as_str) == Some(protocol) { item.get("Addr").and_then(Value::as_str) } else { None }
    })).context("connector response has no matching address")?;
    let body = auth_body(token);
    let (addr, response) = cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, async {
        let addr = lookup_host(addr_text).await?.next().context("connector address did not resolve")?;
        let mut stream = timed(TcpStream::connect(addr)).await.with_context(|| format!("connect cloudpush {addr}"))?;
        let request = frame(0x1c05, 1, &body);
        let mut pending = request.as_slice();
        while !pending.is_empty() {
            let n = timed(stream.write(pending)).await?;
            if n == 0 { return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()); }
            pending = &pending[n..];
        }
        timed(stream.flush()).await?;
        let mut header = [0u8; 25];
        read_frame_bytes(&mut stream, &mut header).await.context("cloudpush Auth response header")?;
        if u32::from_le_bytes(header[0..4].try_into().unwrap()) != 0x4b837900 { bail!("cloudpush bad response magic"); }
        let hlen = u16::from_le_bytes(header[6..8].try_into().unwrap()) as usize;
        let blen = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
        if hlen != 25 || blen > 1024 * 1024 { bail!("cloudpush unexpected response header hlen={hlen} blen={blen}"); }
        let _msg_type = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let _msg_id = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let mut response = vec![0u8; blen];
        read_frame_bytes(&mut stream, &mut response).await.context("cloudpush Auth response body")?;
        Ok::<_, anyhow::Error>((addr, response))
    })?;
    let result = response_result(&response).unwrap_or_default();
    let enc = connector.get("EncryptInfo");
    Ok(CloudPushAuthProbe {
        protocol: protocol.to_owned(), endpoint: addr.to_string(), result, auth_bytes: body.len() + 25,
        encryption_algorithm: enc.and_then(|e| e.get("AlgorithmType")).and_then(Value::as_i64),
        encryption_key_hex_len: enc.and_then(|e| e.get("Key")).and_then(Value::as_str).map(str::len).unwrap_or(0),
        encryption_iv_hex_len: enc.and_then(|e| e.get("Iv")).and_then(Value::as_str).map(str::len).unwrap_or(0),
    })
}

fn ensure_tcp(protocol: &str) -> Result<()> {
    if protocol != "tcp" { bail!("native encrypted cloudpush session is currently implemented for TCP only"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_frame_matches_live_tcp_v3_layout() {
        let body = auth_body("0123456789abcdef0123456789abcdef");
        let wire = frame(0x1c05, 1, &body);
        assert_eq!(&wire[0..4], &0x4b837900u32.to_le_bytes());
        assert_eq!(u16::from_le_bytes([wire[4], wire[5]]), 3);
        assert_eq!(u16::from_le_bytes([wire[6], wire[7]]), 25);
        assert_eq!(u32::from_le_bytes(wire[12..16].try_into().unwrap()), 0x1c05);
        assert_eq!(u64::from_le_bytes(wire[16..24].try_into().unwrap()), 1);
        assert_eq!(wire[24], 1);
        assert_eq!(wire.len(), 25 + body.len());
        assert_eq!(body[0], 0x18);
        assert_eq!(body[1], 0x00);
        assert!(body.windows(32).any(|w| w == b"0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn extracts_auth_result_from_captured_success_shape() {
        let body = hex_body();
        assert_eq!(response_result(&body).as_deref(), Some("OK"));
    }

    fn hex_body() -> Vec<u8> {
        let hex = "1b02880c636f6e74656e745f7479706504746578740c6368616e6e656c5f6e616d65047465737418024f4b00";
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }
}
