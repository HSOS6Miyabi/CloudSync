//! Frames of the desktop pipe protocol, shared by the desktop service and the
//! control endpoint of a running workspace owner.
use anyhow::{ensure, Result};

pub const REQUEST_MAGIC: [u8; 4] = *b"CSIP";
pub const RESPONSE_MAGIC: [u8; 4] = *b"CSRP";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 12;
pub const MAX_REQUEST_PAYLOAD: usize = 64 * 1024;
pub const MAX_RESPONSE_PAYLOAD: usize = 4 * 1024 * 1024;
/// Only on verified owner endpoints, never the general desktop dispatcher.
pub const OP_OWNER_CONTROL: u8 = 10;
/// Ordinary processor edit is accepted only on actual owner role endpoint.
pub const OP_OWNER_POLICY_EDIT: u8 = 11;
pub const STATUS_OK: u8 = 0;
/// Wire representation of a `ShellLookup` selection.  Field order matches
/// `docs/desktop-ipc.md` and `windows/desktop_ipc.h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellSelectionWire {
    pub profile: String,
    pub root: String,
    pub state: String,
    pub mode: String,
    pub cloud: bool,
    pub root_id: String,
    pub state_id: String,
    pub relative: String,
    pub excluded: bool,
    pub repository_path: String,
    pub processor_family: cloudsync_base::processor_family::ProcessorFamily,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u8,
    pub payload: Vec<u8>,
}
#[derive(Clone, Copy, Debug)]
#[doc(hidden)] pub struct RequestHeader {
    pub op: u8,
    pub payload_len: usize,
}
/// Encode a complete request frame (header + payload).
pub fn encode_request(op: u8, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= MAX_REQUEST_PAYLOAD, "IPC request payload is too large");
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&REQUEST_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(op);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}
#[doc(hidden)] pub fn decode_request_header(header: &[u8]) -> Result<RequestHeader> {
    ensure!(header.len() == HEADER_LEN, "IPC request header is truncated");
    ensure!(&header[0..4] == &REQUEST_MAGIC, "IPC request magic is invalid");
    ensure!(header[4] == PROTOCOL_VERSION, "unsupported IPC protocol version");
    ensure!(u16::from_le_bytes([header[6], header[7]]) == 0, "IPC request reserved field is not zero");
    let len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    ensure!(len <= MAX_REQUEST_PAYLOAD, "IPC request payload is too large");
    Ok(RequestHeader { op: header[5], payload_len: len })
}
#[doc(hidden)] pub fn encode_response_frame(op: u8, response: &Response) -> Result<Vec<u8>> {
    encode_response_bytes(op, response.status, &response.payload)
}
#[doc(hidden)] pub fn encode_response_bytes(op: u8, status: u8, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= MAX_RESPONSE_PAYLOAD, "IPC response payload is too large");
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&RESPONSE_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(status);
    out.push(op);
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}
#[derive(Clone, Copy, Debug)]
pub struct ResponseHeader {
    pub status: u8,
    pub op: u8,
    pub payload_len: usize,
}
/// Validate a response header and return its decoded fields.
pub fn decode_response_header(header: &[u8]) -> Result<ResponseHeader> {
    ensure!(header.len() == HEADER_LEN, "IPC response header is truncated");
    ensure!(&header[0..4] == &RESPONSE_MAGIC, "IPC response magic is invalid");
    ensure!(header[4] == PROTOCOL_VERSION, "unsupported IPC protocol version");
    ensure!(header[7] == 0, "IPC response reserved field is not zero");
    let len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    ensure!(len <= MAX_RESPONSE_PAYLOAD, "IPC response payload is too large");
    Ok(ResponseHeader { status: header[5], op: header[6], payload_len: len })
}
