//! Persistent Windows named-pipe IPC for the desktop's resident daemon RPCs.
//!
//! The desktop previously spawned `cloudsync.exe` (~35-60 ms) for hot calls
//! (`mount-status --json`, `shell-lookup --path ...`, `storage-usage`,
//! `processor-policy`, `wps-inspect`, etc.).  This module keeps one persistent
//! `ipc-server` process alive for the lifetime of the desktop and serves calls
//! concurrently over multiple instances of a per-launch named pipe so slow
//! network/disk RPCs never head-of-line block fast UI queries.
//!
//! Protocol (all integers little-endian, all strings UTF-8 with a `u32` byte
//! length, all booleans are `u8` 0/1):
//!
//! Request header (12 bytes):
//!   `CSIP` magic, `u8` version (=1), `u8` op, `u16` reserved (=0),
//!   `u32` payload length, followed by the payload.
//!
//! Response header (12 bytes):
//!   `CSRP` magic, `u8` version (=1), `u8` status, `u8` op (echo),
//!   `u8` reserved (=0), `u32` payload length, followed by the payload.
//!
//! Status `0` means the payload is the operation's structured response; any
//! other status carries a UTF-8 error message.  CLI commands keep their
//! existing JSON stdout contract unchanged.  `tests` below verify semantic
//! parity between the two.
//!
//! Operations:
//!   * `1 mount_status`: empty request -> binary updated_at, live mounts, stale mounts.
//!   * `2 shell_lookup`: path -> binary workspace selection.
//!   * `3 storage_usage`: local root path -> binary capacity report (no `--storage`).
//!   * `4 quit`: empty -> empty, then the server exits cleanly.
//!   * `5 storage_usage_v2`: binary request (`root`, `storage`, `state`, plus optional
//!     extended `kind`, `server_url`, `restic_repo`, transient zeroized `secret`), optional Native server security bitmask) ->
//!     UTF-8 JSON `UsageReport`.
//!   * `6 processor_policy`: UTF-8 JSON ordinary workspace `processor-policy` request
//!     (`get`, `set-default`, `set-rule`, `remove-rule`) -> UTF-8 JSON policy snapshot.
//!   * `7 wps_inspect`: UTF-8 JSON WPS folder/space inspect request -> UTF-8 JSON tree.
//!   * `8 cli_json_rpc`: UTF-8 JSON allowlisted structured RPC dispatch (no arbitrary
//!     shell execution; transient secrets are zeroized immediately).
//!   * `9 key_backup`: private binary password backup or recovery. Handled
//!     outside general dispatch so plaintext never enters a Debug response.
//!
//! Security: the desktop generates a fresh random pipe name per launch and
//! the server uses the default same-user DACL, `reject_remote_clients(true)`,
//! and `first_pipe_instance(true)` for the initial listener.  Ambient secrets
//! are stripped from the server environment and never persisted on the server;
//! any per-request transient secret is wrapped in `Zeroizing` and wiped on drop.

use crate::remote_store::OpenStore;
use crate::storage_config::ConnectionSecurity;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::vfs_mount::capacity::{self, UsageReport};
use crate::vfs_mount::status::{self, MountRecord};
use crate::workspaces::Registry;

pub const REQUEST_MAGIC: [u8; 4] = *b"CSIP";
pub const RESPONSE_MAGIC: [u8; 4] = *b"CSRP";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 12;
pub const MAX_REQUEST_PAYLOAD: usize = 64 * 1024;
pub const MAX_RESPONSE_PAYLOAD: usize = 4 * 1024 * 1024;
pub const MAX_STRING_BYTES: usize = 64 * 1024 - 1;
pub const MAX_PATH_BYTES: usize = 32 * 1024;
pub const MAX_MOUNTS: usize = 256;
pub const MAX_FIELD_COUNT: usize = 4;
pub const MAX_CONCURRENT_CLIENTS: usize = 16;

pub const OP_MOUNT_STATUS: u8 = 1;
pub const OP_SHELL_LOOKUP: u8 = 2;
pub const OP_STORAGE_USAGE: u8 = 3;
pub const OP_QUIT: u8 = 4;
pub const OP_STORAGE_USAGE_V2: u8 = 5;
pub const OP_PROCESSOR_POLICY: u8 = 6;
pub const OP_WPS_INSPECT: u8 = 7;
pub const OP_CLI_JSON_RPC: u8 = 8;
pub const OP_KEY_BACKUP: u8 = 9;
/// Only on verified owner endpoints, never the general desktop dispatcher.
pub const OP_OWNER_CONTROL: u8 = 10;
/// Ordinary processor edit is accepted only on actual owner role endpoint.
pub const OP_OWNER_POLICY_EDIT: u8 = 11;

pub const STORAGE_USAGE_KIND_AUTO: u8 = 0;
pub const STORAGE_USAGE_KIND_LOCAL_ROOT: u8 = 1;
pub const STORAGE_USAGE_KIND_STORAGE_CONFIG: u8 = 2;
pub const STORAGE_USAGE_KIND_SERVER_API: u8 = 3;
pub const STORAGE_USAGE_KIND_RESTIC_REPO: u8 = 4;

pub const STATUS_OK: u8 = 0;
pub const STATUS_ERROR: u8 = 1;
pub const STATUS_UNKNOWN_OP: u8 = 2;
pub const STATUS_BAD_REQUEST: u8 = 3;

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
    pub processor_family: crate::processor_family::ProcessorFamily,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestHeader {
    pub(crate) op: u8,
    pub(crate) payload_len: usize,
}

// ---------------------------------------------------------------------------
// Primitive encoding / decoding with strict bounds.
// ---------------------------------------------------------------------------

struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn boolean(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn str(&mut self, s: &str) -> Result<()> {
        ensure!(s.len() <= MAX_STRING_BYTES, "IPC string field is too long");
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }
    fn opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.u32(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.u64(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_f64(&mut self, v: Option<f64>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.f64(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_str(&mut self, v: Option<&str>) -> Result<()> {
        match v {
            Some(s) => {
                self.u8(1);
                self.str(s)?;
            }
            None => self.u8(0),
        }
        Ok(())
    }
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.remaining(), "IPC payload is truncated");
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn f64(&mut self) -> Result<f64> {
        let v = f64::from_bits(self.u64()?);
        ensure!(v.is_finite(), "IPC floating point field is not finite");
        Ok(v)
    }
    fn boolean(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => bail!("IPC boolean field is not 0 or 1"),
        }
    }
    fn str(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        ensure!(len <= MAX_STRING_BYTES, "IPC string field is too long");
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).context("IPC string field is not valid UTF-8")
    }
    fn opt_u32(&mut self) -> Result<Option<u32>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32()?)),
            _ => bail!("IPC optional field tag is invalid"),
        }
    }
    fn opt_u64(&mut self) -> Result<Option<u64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => bail!("IPC optional field tag is invalid"),
        }
    }
    fn opt_f64(&mut self) -> Result<Option<f64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.f64()?)),
            _ => bail!("IPC optional field tag is invalid"),
        }
    }
    fn opt_str(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            _ => bail!("IPC optional field tag is invalid"),
        }
    }
    fn count(&mut self, limit: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        ensure!(n <= limit, "IPC list count exceeds limit");
        Ok(n)
    }
    fn finish(&self) -> Result<()> {
        ensure!(self.remaining() == 0, "IPC payload has trailing bytes");
        Ok(())
    }
}

fn path_bytes_lossy(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn read_single_path(payload: &[u8]) -> Result<String> {
    let mut d = Decoder::new(payload);
    let path = d.str()?;
    d.finish()?;
    ensure!(!path.is_empty(), "IPC path is empty");
    ensure!(path.len() <= MAX_PATH_BYTES, "IPC path is too long");
    ensure!(!path.contains('\0'), "IPC path contains a NUL byte");
    Ok(path)
}

fn path_payload(path: &str) -> Vec<u8> {
    let mut e = Encoder::new();
    let _ = e.str(path);
    e.buf
}

// ---------------------------------------------------------------------------
// Frame headers.
// ---------------------------------------------------------------------------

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

pub(crate) fn decode_request_header(header: &[u8]) -> Result<RequestHeader> {
    ensure!(header.len() == HEADER_LEN, "IPC request header is truncated");
    ensure!(&header[0..4] == &REQUEST_MAGIC, "IPC request magic is invalid");
    ensure!(header[4] == PROTOCOL_VERSION, "unsupported IPC protocol version");
    ensure!(u16::from_le_bytes([header[6], header[7]]) == 0, "IPC request reserved field is not zero");
    let len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    ensure!(len <= MAX_REQUEST_PAYLOAD, "IPC request payload is too large");
    Ok(RequestHeader { op: header[5], payload_len: len })
}

/// Decode a full request frame (used by tests and potential in-process callers).
pub fn decode_request(frame: &[u8]) -> Result<(u8, Vec<u8>)> {
    ensure!(frame.len() >= HEADER_LEN, "IPC request frame is truncated");
    let header = decode_request_header(&frame[..HEADER_LEN])?;
    ensure!(frame.len() == HEADER_LEN + header.payload_len, "IPC request frame length does not match header");
    Ok((header.op, frame[HEADER_LEN..].to_vec()))
}

pub(crate) fn encode_response_frame(op: u8, response: &Response) -> Result<Vec<u8>> {
    encode_response_bytes(op, response.status, &response.payload)
}

fn encode_response_bytes(op: u8, status: u8, payload: &[u8]) -> Result<Vec<u8>> {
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

// ---------------------------------------------------------------------------
// Binary payloads.
// ---------------------------------------------------------------------------

fn encode_opt_u16_as_u32(e: &mut Encoder, v: Option<u16>) {
    e.opt_u32(v.map(u32::from));
}

fn encode_mount_record(e: &mut Encoder, r: &MountRecord) -> Result<()> {
    e.str(&r.mountpoint)?;
    e.str(&r.remote)?;
    e.str(&r.backend)?;
    e.str(&r.state)?;
    e.u32(r.pid);
    e.boolean(r.network_mode);
    e.opt_u32(r.drive_type);
    e.str(&r.volname)?;
    e.boolean(r.read_only);
    e.str(&r.profile)?;
    e.str(&r.cache_mode)?;
    e.str(&r.cache_dir)?;
    e.str(&r.cache_max_size)?;
    e.str(&r.cache_max_age)?;
    e.str(&r.read_ahead)?;
    e.str(&r.read_chunk_size)?;
    e.str(&r.dir_cache_time)?;
    e.str(&r.attr_timeout)?;
    e.u64(r.started_at);
    e.opt_str(r.error.as_deref())?;
    encode_opt_u16_as_u32(e, r.control_port);
    e.opt_str(r.control_token.as_deref())?;
    e.opt_u32(r.daemon_pid);
    e.opt_str(r.root.as_deref())?;
    e.opt_str(r.driver.as_deref())?;
    Ok(())
}

fn decode_mount_record(d: &mut Decoder<'_>) -> Result<MountRecord> {
    let mountpoint = d.str()?;
    let remote = d.str()?;
    let backend = d.str()?;
    let state = d.str()?;
    let pid = d.u32()?;
    let network_mode = d.boolean()?;
    let drive_type = d.opt_u32()?;
    let volname = d.str()?;
    let read_only = d.boolean()?;
    let profile = d.str()?;
    let cache_mode = d.str()?;
    let cache_dir = d.str()?;
    let cache_max_size = d.str()?;
    let cache_max_age = d.str()?;
    let read_ahead = d.str()?;
    let read_chunk_size = d.str()?;
    let dir_cache_time = d.str()?;
    let attr_timeout = d.str()?;
    let started_at = d.u64()?;
    let error = d.opt_str()?;
    let control_port = match d.opt_u32()? {
        Some(v) => Some(u16::try_from(v).context("IPC control_port is out of range")?),
        None => None,
    };
    let control_token = d.opt_str()?;
    let daemon_pid = d.opt_u32()?;
    let root = d.opt_str()?;
    let driver = d.opt_str()?;
    Ok(MountRecord {
        mountpoint,
        remote,
        backend,
        state,
        pid,
        network_mode,
        drive_type,
        volname,
        read_only,
        profile,
        cache_mode,
        cache_dir,
        cache_max_size,
        cache_max_age,
        read_ahead,
        read_chunk_size,
        dir_cache_time,
        attr_timeout,
        started_at,
        error,
        control_port,
        control_token,
        daemon_pid,
        effective: None,
        root,
        driver,
    })
}

/// `mount_status` payload: `u64 updated_at`, `u32 mount_count`, mount records,
/// `u32 stale_count`, stale records.  `MountRecord.effective` is the only
/// `MountRecord` field not carried (it is an arbitrary JSON blob unused by the
/// desktop UI and has no stable binary schema).
pub fn encode_mount_status(updated_at: u64, mounts: &[MountRecord], stale: &[MountRecord]) -> Result<Vec<u8>> {
    ensure!(mounts.len() <= MAX_MOUNTS && stale.len() <= MAX_MOUNTS, "IPC mount list exceeds limit");
    let mut e = Encoder::new();
    e.u64(updated_at);
    e.u32(mounts.len() as u32);
    for m in mounts {
        encode_mount_record(&mut e, m)?;
    }
    e.u32(stale.len() as u32);
    for m in stale {
        encode_mount_record(&mut e, m)?;
    }
    Ok(e.buf)
}

pub fn decode_mount_status(payload: &[u8]) -> Result<(u64, Vec<MountRecord>, Vec<MountRecord>)> {
    let mut d = Decoder::new(payload);
    let updated_at = d.u64()?;
    let mount_count = d.count(MAX_MOUNTS)?;
    let mut mounts = Vec::with_capacity(mount_count);
    for _ in 0..mount_count {
        mounts.push(decode_mount_record(&mut d)?);
    }
    let stale_count = d.count(MAX_MOUNTS)?;
    let mut stale = Vec::with_capacity(stale_count);
    for _ in 0..stale_count {
        stale.push(decode_mount_record(&mut d)?);
    }
    d.finish()?;
    Ok((updated_at, mounts, stale))
}

/// `storage_usage` payload: `u32 version` (=1), `state`, `backend`, `source`,
/// `opt u64 total_bytes`, `opt u64 used_bytes`, `opt u64 free_bytes`,
/// `opt f64 percent_used`, `opt u64 workspace_bytes`, `detail`,
/// `opt error`, `u64 collected_at`.
pub fn encode_storage_usage(r: &UsageReport) -> Result<Vec<u8>> {
    let mut e = Encoder::new();
    e.u32(r.version);
    e.str(&r.state)?;
    e.str(&r.backend)?;
    e.str(&r.source)?;
    e.opt_u64(r.total_bytes);
    e.opt_u64(r.used_bytes);
    e.opt_u64(r.free_bytes);
    e.opt_f64(r.percent_used);
    e.opt_u64(r.workspace_bytes);
    e.str(&r.detail)?;
    e.opt_str(r.error.as_deref())?;
    e.u64(r.collected_at);
    Ok(e.buf)
}

pub fn decode_storage_usage(payload: &[u8]) -> Result<UsageReport> {
    let mut d = Decoder::new(payload);
    let version = d.u32()?;
    ensure!(version == 1, "unsupported storage-usage payload version");
    let state = d.str()?;
    let backend = d.str()?;
    let source = d.str()?;
    let total_bytes = d.opt_u64()?;
    let used_bytes = d.opt_u64()?;
    let free_bytes = d.opt_u64()?;
    let percent_used = d.opt_f64()?;
    let workspace_bytes = d.opt_u64()?;
    let detail = d.str()?;
    let error = d.opt_str()?;
    let collected_at = d.u64()?;
    d.finish()?;
    Ok(UsageReport {
        version,
        state,
        backend,
        source,
        total_bytes,
        used_bytes,
        free_bytes,
        percent_used,
        workspace_bytes,
        detail,
        error,
        collected_at,
    })
}

/// `shell_lookup` payload: workspace `profile`, `root`, `state`, `mode`,
/// `u8 cloud`, `root_id`, `state_id`; then selection `relative`,
/// `u8 excluded`, `repository_path`, then mandatory canonical `processor_family`.
pub fn encode_shell_selection(selection: &crate::workspaces::Selection) -> Result<Vec<u8>> {
    let w = &selection.workspace;
    ensure!((w.mode == "restic") == (w.processor_family == crate::processor_family::ProcessorFamily::Restic),
        "shell selection mode and processor family differ");
    let mut e = Encoder::new();
    e.str(&w.profile)?;
    e.str(&path_bytes_lossy(&w.root))?;
    e.str(&path_bytes_lossy(&w.state))?;
    e.str(&w.mode)?;
    e.boolean(w.cloud);
    e.str(w.root_id())?;
    e.str(w.state_id())?;
    e.str(&selection.relative)?;
    e.boolean(selection.excluded);
    e.str(&selection.repository_path)?;
    e.str(w.processor_family.as_str())?;
    Ok(e.buf)
}

pub fn decode_shell_selection(payload: &[u8]) -> Result<ShellSelectionWire> {
    let mut d = Decoder::new(payload);
    let profile = d.str()?;
    let root = d.str()?;
    let state = d.str()?;
    let mode = d.str()?;
    let cloud = d.boolean()?;
    let root_id = d.str()?;
    let state_id = d.str()?;
    let relative = d.str()?;
    let excluded = d.boolean()?;
    let repository_path = d.str()?;
    use crate::processor_family::ProcessorFamily;
    let processor_family = match d.str()?.as_str() {
        "cloudsync" => ProcessorFamily::CloudSync,
        "restic" => ProcessorFamily::Restic,
        _ => bail!("unknown shell selection processor family"),
    };
    ensure!((mode == "restic") == (processor_family == ProcessorFamily::Restic),
        "shell selection mode and processor family differ");
    d.finish()?;
    Ok(ShellSelectionWire { profile, root, state, mode, cloud, root_id, state_id, relative, excluded, repository_path, processor_family })
}

// ---------------------------------------------------------------------------
// Dispatch.
// ---------------------------------------------------------------------------

fn ok(payload: Vec<u8>) -> Response {
    Response { status: STATUS_OK, payload }
}

fn error(status: u8, message: impl Into<String>) -> Response {
    Response { status, payload: message.into().into_bytes() }
}

fn validate_opt_str_field(s: &str, max_len: usize, label: &str) -> Result<()> {
    ensure!(s.len() <= max_len, "IPC {label} is too long");
    ensure!(!s.contains('\0'), "IPC {label} contains a NUL byte");
    Ok(())
}

fn opt_non_empty(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

fn opt_path(s: &str) -> Option<&Path> {
    opt_non_empty(s).map(Path::new)
}

/// Encode the compact 3-string `OP_STORAGE_USAGE_V2` payload (`root`, `storage`, `state`).
pub fn encode_storage_usage_v2_request(root: &str, storage: &str, state: &str) -> Result<Vec<u8>> {
    validate_opt_str_field(root, MAX_PATH_BYTES, "root path")?;
    validate_opt_str_field(storage, MAX_PATH_BYTES, "storage path")?;
    validate_opt_str_field(state, MAX_PATH_BYTES, "state path")?;
    let mut e = Encoder::new();
    e.str(root)?;
    e.str(storage)?;
    e.str(state)?;
    ensure!(e.buf.len() <= MAX_REQUEST_PAYLOAD, "IPC request payload is too large");
    Ok(e.buf)
}

/// Encode the extended `OP_STORAGE_USAGE_V2` payload covering LocalRoot, StorageConfig,
/// ServerApi, and ResticRepo, with an optional transient secret wiped on the server.
pub fn encode_storage_usage_v2_extended_request(
    kind: u8,
    root: &str,
    storage: &str,
    state: &str,
    server_url: &str,
    restic_repo: &str,
    secret: &str,
) -> Result<Vec<u8>> {
    ensure!(kind <= STORAGE_USAGE_KIND_RESTIC_REPO, "invalid storage-usage v2 kind");
    validate_opt_str_field(root, MAX_PATH_BYTES, "root path")?;
    validate_opt_str_field(storage, MAX_PATH_BYTES, "storage path")?;
    validate_opt_str_field(state, MAX_PATH_BYTES, "state path")?;
    validate_opt_str_field(server_url, MAX_PATH_BYTES, "server URL")?;
    validate_opt_str_field(restic_repo, MAX_PATH_BYTES, "restic repository")?;
    validate_opt_str_field(secret, MAX_STRING_BYTES, "transient secret")?;
    let mut e = Encoder::new();
    e.str(root)?;
    e.str(storage)?;
    e.str(state)?;
    e.u8(kind);
    e.str(server_url)?;
    e.str(restic_repo)?;
    e.str(secret)?;
    ensure!(e.buf.len() <= MAX_REQUEST_PAYLOAD, "IPC request payload is too large");
    Ok(e.buf)
}

/// Encode an explicit Native Server capacity security policy after the legacy
/// extended payload. Other capacity routes have no such optional extension.
pub fn encode_storage_usage_v2_native_security_request(
    root:&str,server_url:&str,secret:&str,security:ConnectionSecurity
)->Result<Vec<u8>>{
    let mut bytes=encode_storage_usage_v2_extended_request(STORAGE_USAGE_KIND_SERVER_API,root,"","",server_url,"",secret)?;
    let mask=(security.ignore_tls_certificate_errors as u8)
        |((security.follow_redirects as u8)<<1)
        |((security.allow_cross_domain_redirects as u8)<<2)
        |((security.allow_credential_forwarding as u8)<<3);
    bytes.push(mask);
    ensure!(bytes.len()<=MAX_REQUEST_PAYLOAD,"IPC request payload is too large");
    Ok(bytes)
}

struct StorageUsageV2Request {
    kind: u8,
    security: ConnectionSecurity,
    root: String,
    storage: String,
    state: String,
    server_url: String,
    restic_repo: String,
    secret: Zeroizing<String>,
}

fn decode_storage_usage_v2_request(payload: &[u8]) -> Result<StorageUsageV2Request> {
    let mut d = Decoder::new(payload);
    let root = d.str()?;
    let storage = d.str()?;
    let state = d.str()?;
    validate_opt_str_field(&root, MAX_PATH_BYTES, "root path")?;
    validate_opt_str_field(&storage, MAX_PATH_BYTES, "storage path")?;
    validate_opt_str_field(&state, MAX_PATH_BYTES, "state path")?;
    if d.remaining() == 0 {
        return Ok(StorageUsageV2Request {
            kind: STORAGE_USAGE_KIND_AUTO,
            security: ConnectionSecurity::default(),
            root,
            storage,
            state,
            server_url: String::new(),
            restic_repo: String::new(),
            secret: Zeroizing::new(String::new()),
        });
    }
    let kind = d.u8()?;
    ensure!(kind <= STORAGE_USAGE_KIND_RESTIC_REPO, "invalid storage-usage v2 kind");
    let server_url = d.str()?;
    let restic_repo = d.str()?;
    let secret = Zeroizing::new(d.str()?);
    let security=if d.remaining()==0{
        ConnectionSecurity::default()
    }else{
        ensure!(d.remaining()==1&&
            (kind==STORAGE_USAGE_KIND_SERVER_API||(kind==STORAGE_USAGE_KIND_AUTO&&!server_url.trim().is_empty())),
            "invalid storage-usage Native connection security extension");
        let mask=d.u8()?;
        ensure!(mask<=0x0f,"invalid storage-usage Native connection security mask");
        ConnectionSecurity{ignore_tls_certificate_errors:mask&1!=0,follow_redirects:mask&2!=0,
            allow_cross_domain_redirects:mask&4!=0,allow_credential_forwarding:mask&8!=0}
    };
    d.finish()?;
    validate_opt_str_field(&server_url, MAX_PATH_BYTES, "server URL")?;
    validate_opt_str_field(&restic_repo, MAX_PATH_BYTES, "restic repository")?;
    validate_opt_str_field(&secret, MAX_STRING_BYTES, "transient secret")?;
    Ok(StorageUsageV2Request {
        kind,
        security,
        root,
        storage,
        state,
        server_url,
        restic_repo,
        secret,
    })
}

#[cfg(test)]
#[test]
fn storage_usage_v2_native_connection_security_ext_is_exact(){
    let legacy=encode_storage_usage_v2_extended_request(STORAGE_USAGE_KIND_SERVER_API,"","","","https://fixture.invalid","","dummy-secret").unwrap();
    assert_eq!(decode_storage_usage_v2_request(&legacy).unwrap().security,ConnectionSecurity::default());
    for mask in 0..16{
        let expected=ConnectionSecurity{ignore_tls_certificate_errors:mask&1!=0,follow_redirects:mask&2!=0,
            allow_cross_domain_redirects:mask&4!=0,allow_credential_forwarding:mask&8!=0};
        let wire=encode_storage_usage_v2_native_security_request("","https://fixture.invalid","dummy-secret",expected).unwrap();
        assert_eq!(&wire[..wire.len()-1],legacy.as_slice());
        assert_eq!(wire.last(),Some(&mask));
        let decoded=decode_storage_usage_v2_request(&wire).unwrap();
        assert_eq!(decoded.security,expected);assert_eq!(decoded.secret.as_str(),"dummy-secret");
    }
    let mut bad=legacy.clone();bad.push(0x10);
    assert!(decode_storage_usage_v2_request(&bad).is_err());
    let mut extra=legacy;extra.extend_from_slice(&[0x02,0]);
    assert!(decode_storage_usage_v2_request(&extra).is_err());
    let mut other=encode_storage_usage_v2_extended_request(STORAGE_USAGE_KIND_STORAGE_CONFIG,"","dummy.json","","","","").unwrap();
    other.push(0x02);assert!(decode_storage_usage_v2_request(&other).is_err());
}
fn dispatch_storage_usage_v2(payload: &[u8]) -> Response {
    let req = match decode_storage_usage_v2_request(payload) {
        Ok(r) => r,
        Err(e) => return error(STATUS_BAD_REQUEST, format!("{e:#}")),
    };
    let root = opt_path(&req.root);
    let storage = opt_path(&req.storage);
    let state = opt_path(&req.state);
    let server_url = opt_non_empty(&req.server_url);
    let restic_repo = opt_non_empty(&req.restic_repo);
    let secret = opt_non_empty(&req.secret);

    let report = match req.kind {
        STORAGE_USAGE_KIND_LOCAL_ROOT => {
            if root.is_none() {
                return error(STATUS_BAD_REQUEST, "storage-usage v2 local root is empty");
            }
            capacity::report_with_state(root, None, state)
        }
        STORAGE_USAGE_KIND_STORAGE_CONFIG => {
            if storage.is_none() {
                return error(STATUS_BAD_REQUEST, "storage-usage v2 storage config path is empty");
            }
            capacity::report_with_state(root, storage, state)
        }
        STORAGE_USAGE_KIND_SERVER_API => {
            let Some(url) = server_url else {
                return error(STATUS_BAD_REQUEST, "storage-usage v2 server_url is empty");
            };
            capacity::report_server_with_security(url, secret, root, req.security)
        }
        STORAGE_USAGE_KIND_RESTIC_REPO => {
            if restic_repo.is_none() && storage.is_none() {
                return error(STATUS_BAD_REQUEST, "storage-usage v2 restic_repo or storage is required");
            }
            capacity::report_restic(restic_repo.unwrap_or(""), storage, root)
        }
        STORAGE_USAGE_KIND_AUTO => {
            if let Some(url) = server_url {
                capacity::report_server_with_security(url, secret, root, req.security)
            } else if let Some(repo) = restic_repo {
                capacity::report_restic(repo, storage, root)
            } else if root.is_none() && storage.is_none() {
                return error(
                    STATUS_BAD_REQUEST,
                    "storage-usage v2 requires root, storage, server_url, or restic_repo",
                );
            } else {
                capacity::report_with_state(root, storage, state)
            }
        }
        other => return error(STATUS_BAD_REQUEST, format!("invalid storage-usage v2 kind {other}")),
    };

    match serde_json::to_vec(&report) {
        Ok(bytes) => ok(bytes),
        Err(e) => error(STATUS_ERROR, format!("{e:#}")),
    }
}

fn deserialize_opt_string_or_bool<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrBool {
        Str(String),
        Bool(bool),
    }
    let opt = Option::<StringOrBool>::deserialize(deserializer)?;
    Ok(opt.map(|v| match v {
        StringOrBool::Str(s) => s,
        StringOrBool::Bool(true) => "on".to_owned(),
        StringOrBool::Bool(false) => "off".to_owned(),
    }))
}

// Explicit opt-in to the separately qualified asynchronous read-only
// endpoint. Never infer owner/epoch authority from the old refresh hint.
#[cfg(windows)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopBrowseObserve{
    workspace_generation:u64,
    snapshot_epoch:u64,
    refresh:bool,
    #[serde(default)]
    history_metadata_binding:Option<String>,
    #[serde(default)]
    recycle_metadata_binding:Option<String>,
    #[serde(default)]
    recycle_origin_label:Option<String>,
}

#[derive(Deserialize)]
struct ProcessorPolicyRequest {
    action: String,
    #[serde(default)]
    wps_key_ready: Option<bool>,
    root: String,
    state: String,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    compression_level: Option<i8>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_bool")]
    content_crypt: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_bool")]
    pack: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_bool")]
    self_preview: Option<String>,
    #[serde(default, alias = "split")]
    split_mode: Option<String>,
    #[serde(default, alias = "split_threshold_bytes")]
    threshold_bytes: Option<u64>,
    #[serde(default, alias = "split_part_bytes")]
    part_bytes: Option<u64>,
    #[serde(default, alias = "split_threshold_mib")]
    threshold_mib: Option<u64>,
    #[serde(default, alias = "split_part_mib")]
    part_mib: Option<u64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    expected_split_revision: Option<u64>,
    #[serde(default)] expected_control_generation:Option<u64>,
    #[cfg(windows)] #[serde(default)] split_checksum_compatibility:Option<crate::large_file_chunk_policy::ExternalHashCompatibility>,
    #[cfg(windows)] #[serde(default)] initial_route_selection:Option<crate::owner_control_ipc::InitialRouteSelection>,
    #[cfg(windows)] #[serde(default)] initial_route_preview_token:Option<String>,
    #[cfg(windows)] #[serde(default)] confirm_initial_route_activation:bool,
    #[cfg(windows)] #[serde(default)] qualification_purpose:Option<crate::owner_control_ipc::QualificationPurpose>,
    #[cfg(windows)] #[serde(default)] qualification_preview_token:Option<String>,
    #[cfg(windows)] #[serde(default)] confirm_synthetic_probe:bool,
    #[cfg(windows)] #[serde(default)] management_policy_change:Option<crate::owner_control_ipc::ManagementPolicyChange>,
    #[cfg(windows)] #[serde(default)] management_probe_proof:Option<String>,
    #[cfg(windows)] #[serde(default)] management_preview_token:Option<String>,
    #[cfg(windows)] #[serde(default)] confirm_management_policy_change:bool,
    #[cfg(windows)] #[serde(default)] confirm_management_native_warning:bool,
    #[cfg(windows)] #[serde(default)] history_preview_token:Option<String>,
    #[cfg(windows)] #[serde(default)] history_logical_id:Option<String>,
    #[cfg(windows)] #[serde(default)] history_version_token:Option<String>,
    #[cfg(windows)] #[serde(default)] history_cursor:Option<String>,
    #[cfg(windows)] #[serde(default)] history_page_limit:Option<u16>,
    #[cfg(windows)] #[serde(default)] recycle_origin:Option<cloudsync_base::remote_recycle::RecycledGroupOrigin>,
    #[cfg(windows)] #[serde(default)] recycle_group_token:Option<String>,
    #[cfg(windows)] #[serde(default)] recycle_cursor:Option<String>,
    #[cfg(windows)] #[serde(default)] recycle_page_limit:Option<u16>,
    #[cfg(windows)] #[serde(default)] alternate_restore_relative:Option<String>,
    #[cfg(windows)] #[serde(default)] recycle_preview_token:Option<String>,
    #[cfg(windows)] #[serde(default)] recycle_restore_preflight:Option<String>,
    #[cfg(windows)] #[serde(default)] confirm_irreversible:bool,
    #[cfg(windows)] #[serde(default)] browse_observe:Option<DesktopBrowseObserve>,
    #[cfg(windows)] #[serde(default)] refresh:Option<bool>,
    #[cfg(windows)] #[serde(default)] history_refresh:Option<bool>,
    #[cfg(windows)] #[serde(default)] recycle_refresh:Option<bool>,
}

#[cfg(windows)]
fn open_owner_management_observation(req:&ProcessorPolicyRequest)->Result<crate::processor_family_gate::OwnerControlObservation>{
    use crate::processor_family::ProcessorFamily;
    let root=Path::new(req.root.trim());let state=Path::new(req.state.trim());
    ensure!(req.target.as_deref().is_none_or(|v|v.trim().is_empty()||Path::new(v.trim())==root),"management operation must name whole workspace");
    let storage=req.storage.as_deref().and_then(opt_path).context("verified workspace owner requires storage configuration")?;
    let config=crate::remote_store::Config::read(storage)?;config.require_processor_family(ProcessorFamily::CloudSync)?;
    let registry=crate::workspaces::Registry::user()?;
    let (profile,mode)=registry.locate_ordinary_policy_profile(root,state)?;
    ensure!(mode=="direct"||config.backend==mode,"policy transport differs from registered workspace owner");
    let route=crate::processor_family_gate::RegisteredWorkspaceRoute::preflight_shared_existing(&profile,root,state,&mode,ProcessorFamily::CloudSync,&config)?;
    route.open_control_observation(&config)
}

#[cfg(windows)]
fn forward_owner_management_observation(req:&ProcessorPolicyRequest,action:&str)->Result<crate::owner_control_ipc::PolicyClientOutcome>{
    use crate::owner_control_ipc::{self as ipc,PolicyEditCommand,PolicyEditWire,HistoryEditWire,RecycleEditWire,QualificationEditWire,ManagementPolicyEditWire,InitialRoutePromotionEditWire};
    let observation=open_owner_management_observation(req)?;
    let origin=||req.recycle_origin.context("explicit recycle origin required");
    let group=||req.recycle_group_token.clone().context("exact recycle group token required");
    let token=||req.recycle_preview_token.clone().context("exact recycle preview token required");
    let edit=match action{
        "history-observe"=>PolicyEditWire::History{request:HistoryEditWire::Observe},
        "history-list-versions"=>PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id:req.history_logical_id.clone(),cursor:req.history_cursor.clone(),limit:req.history_page_limit.context("history page limit required")?}},
        "history-preview-version"=>PolicyEditWire::History{request:HistoryEditWire::PreviewVersion{logical_id:req.history_logical_id.clone().context("exact logical history identity required")?,version_token:req.history_version_token.clone().context("exact history version token required")?}},
        "history-preview-purge"=>PolicyEditWire::History{request:HistoryEditWire::PreviewPurge},
        "history-purge"=>PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:req.history_preview_token.clone().context("exact history purge preview required")?,confirm_irreversible:req.confirm_irreversible}},
        "recycle-observe"=>PolicyEditWire::Recycle{request:RecycleEditWire::Observe},
        "recycle-list"=>PolicyEditWire::Recycle{request:RecycleEditWire::List{origin:origin()?,cursor:req.recycle_cursor.clone(),limit:req.recycle_page_limit.context("recycle page limit required")?}},
        "recycle-list-members"=>PolicyEditWire::Recycle{request:RecycleEditWire::ListMembers{origin:origin()?,group_token:group()?,cursor:req.recycle_cursor.clone(),limit:req.recycle_page_limit.context("recycle member page limit required")?}},
        "recycle-preview-group"=>PolicyEditWire::Recycle{request:RecycleEditWire::PreviewGroup{origin:origin()?,group_token:group()?}},
        "recycle-preview-restore"=>PolicyEditWire::Recycle{request:RecycleEditWire::PreviewRestore{origin:origin()?,group_token:group()?,alternate_relative:req.alternate_restore_relative.clone()}},
        "recycle-restore"=>PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin:origin()?,group_token:group()?,alternate_relative:req.alternate_restore_relative.clone(),preview_token:token()?,restore_preflight:req.recycle_restore_preflight.clone().context("exact restore preflight required")?}},
        "recycle-preview-permanent-delete"=>PolicyEditWire::Recycle{request:RecycleEditWire::PreviewPermanentDelete{origin:origin()?,group_token:group()?}},
        "recycle-permanent-delete"=>PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin:origin()?,group_token:group()?,preview_token:token()?,confirm_irreversible:req.confirm_irreversible}},
        "recycle-preview-empty"=>PolicyEditWire::Recycle{request:RecycleEditWire::PreviewEmpty{origin:origin()?}},
        "recycle-empty"=>PolicyEditWire::Recycle{request:RecycleEditWire::Empty{origin:origin()?,preview_token:token()?,confirm_irreversible:req.confirm_irreversible}},
        "initialize-owner-policy"=>PolicyEditWire::InitializeOwnerPolicy,
        "checksum-compatibility-observe"=>{ensure!(req.split_checksum_compatibility.is_none(),"observation cannot edit checksum preference");PolicyEditWire::ObserveChecksumCompatibility},
        "checksum-compatibility-set"=>PolicyEditWire::SetChecksumCompatibility{requested:req.split_checksum_compatibility.context("explicit checksum preference required")?},
        "initial-route-observe"=>{ensure!(req.initial_route_selection.is_none()&&req.initial_route_preview_token.is_none()&&!req.confirm_initial_route_activation,"initial route observation cannot authorize mutation");PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Observe}},
        "initial-route-preview"=>{ensure!(req.initial_route_preview_token.is_none()&&!req.confirm_initial_route_activation,"initial route preview cannot confirm mutation");PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Preview{selection:req.initial_route_selection.context("explicit initial route selection required")?}}},
        "initial-route-confirm"=>PolicyEditWire::InitialRoutePromotion{request:InitialRoutePromotionEditWire::Confirm{selection:req.initial_route_selection.context("explicit initial route selection required")?,preview_token:req.initial_route_preview_token.clone().context("initial route preview token required")?,confirm_layout_activation:req.confirm_initial_route_activation}},
        "qualification-preview"=>{
            ensure!(req.qualification_preview_token.is_none()&&!req.confirm_synthetic_probe,"preview cannot confirm a probe");
            PolicyEditWire::Qualification{request:QualificationEditWire::Preview{purpose:req.qualification_purpose.context("qualification purpose required")?}}
        }
        "qualification-confirm"=>PolicyEditWire::Qualification{request:QualificationEditWire::Confirm{purpose:req.qualification_purpose.context("qualification purpose required")?,preview_token:req.qualification_preview_token.clone().context("exact qualification preview token required")?,confirm_synthetic_probe:req.confirm_synthetic_probe}},
        "management-policy-preview"=>{
            ensure!(req.management_preview_token.is_none()&&!req.confirm_management_policy_change&&!req.confirm_management_native_warning,"preview cannot confirm policy mutation");
            PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Preview{change:req.management_policy_change.context("management policy change required")?,probe_proof:req.management_probe_proof.clone()}}
        }
        "management-policy-confirm"=>PolicyEditWire::ManagementPolicy{request:ManagementPolicyEditWire::Confirm{change:req.management_policy_change.context("management policy change required")?,probe_proof:req.management_probe_proof.clone(),preview_token:req.management_preview_token.clone().context("policy preview required")?,confirm_policy_change:req.confirm_management_policy_change,confirm_native_warning:req.confirm_management_native_warning}},
        _=>anyhow::bail!("owner operation not connected"),
    };
    ipc::call_policy(&observation,PolicyEditCommand{expected_control_generation:req.expected_control_generation.context("current generation required")?,expected_revision:req.expected_revision.context("current revision required")?,expected_split_revision:req.expected_split_revision.context("current split revision required")?,target:None,edit})
}

#[cfg(windows)]
fn owner_browse_request(req:&ProcessorPolicyRequest,action:&str)->Result<crate::owner_control_ipc::BrowseObserveRequest>{
    use crate::owner_control_ipc::{BrowseObserveCommand as Command,BrowseObserveRequest};
    const MAX_EXACT_JSON_INTEGER:u64=9_007_199_254_740_991;
    let flags=req.browse_observe.as_ref().context("explicit browse endpoint request required")?;
    ensure!((1..=MAX_EXACT_JSON_INTEGER).contains(&flags.workspace_generation)&&
        (1..=MAX_EXACT_JSON_INTEGER).contains(&flags.snapshot_epoch),"invalid browse generation or epoch");
    ensure!(req.refresh.is_none_or(|flag|flag==flags.refresh),"conflicting browse refresh flags");
    ensure!(!req.confirm_irreversible&&!req.confirm_synthetic_probe&&!req.confirm_management_policy_change&&
        !req.confirm_management_native_warning&&req.history_preview_token.is_none()&&req.history_version_token.is_none()&&
        req.recycle_group_token.is_none()&&req.recycle_preview_token.is_none()&&req.recycle_restore_preflight.is_none()&&
        req.alternate_restore_relative.is_none()&&req.management_policy_change.is_none()&&req.management_preview_token.is_none()&&
        req.qualification_preview_token.is_none()&&req.qualification_purpose.is_none(),"browse observe cannot authorize mutations or previews");
    let command=match action{
        "history-list-versions"=>{
            let metadata=flags.history_metadata_binding.as_deref().context("ordinary archive metadata binding required")?;
            ensure!(crate::model::valid_hash(metadata)&&metadata.bytes().any(|b|b!=b'0'),"invalid archive metadata binding");
            ensure!(flags.recycle_metadata_binding.is_none()&&flags.recycle_origin_label.is_none()&&
                req.history_refresh.is_none_or(|flag|flag==flags.refresh)&&req.recycle_refresh.is_none()&&
                req.recycle_origin.is_none()&&req.recycle_cursor.is_none()&&req.recycle_page_limit.is_none(),"mixed or conflicting history browse request");
            Command::HistoryListVersions{logical_id:req.history_logical_id.clone(),cursor:req.history_cursor.clone(),
                limit:req.history_page_limit.context("history page limit required")?,refresh:flags.refresh}
        }
        "recycle-observe"|"recycle-list"=>{
            let binding=flags.recycle_metadata_binding.as_deref().context("actual recycle browse metadata binding required")?;
            let origin_label=flags.recycle_origin_label.as_deref().context("actual recycle browse origin required")?;
            ensure!(crate::model::valid_hash(binding)&&binding.bytes().any(|b|b!=b'0')&&
                matches!(origin_label,"managed"|"native"|"unselected"),"invalid recycle metadata binding or origin");
            ensure!(flags.history_metadata_binding.is_none()&&req.history_refresh.is_none()&&
                req.recycle_refresh.is_none_or(|flag|flag==flags.refresh)&&req.history_logical_id.is_none()&&
                req.history_cursor.is_none()&&req.history_page_limit.is_none(),"mixed or conflicting recycle browse request");
            if action=="recycle-observe"{
                ensure!(req.recycle_origin.is_none()&&req.recycle_cursor.is_none()&&req.recycle_page_limit.is_none(),"recycle status cannot name a page");
                Command::RecycleObserve{refresh:flags.refresh}
            }else{
                let origin=req.recycle_origin.context("explicit recycle origin required")?;
                ensure!(origin_label==crate::owner_control_ipc::recycle_origin_label(origin),"recycle browse origin differs from qualified inventory");
                Command::RecycleList{origin,cursor:req.recycle_cursor.clone(),
                    limit:req.recycle_page_limit.context("recycle page limit required")?,refresh:flags.refresh}
            }
        }
        _=>bail!("only read-only ordinary history and recycle browse requests accepted"),
    };
    let request=BrowseObserveRequest{
        expected_control_generation:req.expected_control_generation.context("current generation required")?,
        expected_revision:req.expected_revision.context("current revision required")?,
        expected_split_revision:req.expected_split_revision.context("current split revision required")?,
        workspace_generation:flags.workspace_generation,snapshot_epoch:flags.snapshot_epoch,command,
    };
    request.validate_wire()?;
    Ok(request)
}

#[cfg(windows)]
fn bind_owner_browse_snapshot(snapshot:&mut serde_json::Value,request:&crate::owner_control_ipc::BrowseObserveRequest,flags:&DesktopBrowseObserve)->Result<()> {
    let snapshot=snapshot.as_object_mut().context("owner browse observation must be an object")?;
    for (key,expected) in [
        ("expected_control_generation",request.expected_control_generation),
        ("expected_revision",request.expected_revision),
        ("expected_split_revision",request.expected_split_revision),
        ("snapshot_epoch",request.snapshot_epoch),
    ]{
        ensure!(snapshot.get(key).and_then(serde_json::Value::as_u64)==Some(expected),"owner browse response revision or epoch differs");
    }
    if let Some(ref subject)=flags.history_metadata_binding{
        ensure!(snapshot.get("ordinary_history_metadata_binding").and_then(serde_json::Value::as_str)==Some(subject.as_str())&&
            snapshot.get("ordinary_history_metadata_origin").and_then(serde_json::Value::as_str)==Some("cloudsync_owned_archive")&&
            snapshot.get("ordinary_history_metadata_readonly").and_then(serde_json::Value::as_bool)==Some(true)&&
            snapshot.get("ordinary_history_metadata_supported").and_then(serde_json::Value::as_bool)==Some(true)&&
            !snapshot.contains_key("reference_inventory_origin"),"ordinary history owner metadata binding differs");
    }
    if let Some(ref binding)=flags.recycle_metadata_binding{
        ensure!(snapshot.get("recycle_browse_binding").and_then(serde_json::Value::as_str)==Some(binding.as_str())&&
            snapshot.get("recycle_browse_origin").and_then(serde_json::Value::as_str)==flags.recycle_origin_label.as_deref()&&
            snapshot.get("recycle_browse_readonly").and_then(serde_json::Value::as_bool)==Some(true)&&
            !snapshot.contains_key("reference_inventory_origin"),"recycle owner metadata binding or origin differs");
    }
    ensure!(snapshot.get("browse_workspace_generation").is_none_or(|v|v.as_u64()==Some(request.workspace_generation)),"owner browse workspace generation differs");
    snapshot.insert("browse_workspace_generation".into(),request.workspace_generation.into());
    Ok(())
}

#[cfg(windows)]
fn dispatch_owner_browse(req:&ProcessorPolicyRequest,action:&str)->Response{
    let runtime=match cloudsync_transfer_io::runtime(){Ok(r)=>r,Err(_)=>return error(STATUS_ERROR,"owner browse runtime unavailable")};
    cloudsync_transfer_io::wait_on(runtime,dispatch_owner_browse_async(req,action))
}

#[cfg(windows)]
async fn dispatch_owner_browse_async(req:&ProcessorPolicyRequest,action:&str)->Response{
    use crate::owner_control_ipc::{self as ipc,BrowseObserveClientOutcome as Outcome,BrowseObserveDisposition as Disposition};
    let request=match owner_browse_request(req,action){
        Ok(request)=>request,
        Err(e)=>return error(STATUS_BAD_REQUEST,format!("invalid owner browse request: {e}")),
    };
    let flags=req.browse_observe.as_ref().expect("validated browse flags");
    let observation=match open_owner_management_observation(req){
        Ok(observation)=>observation,
        Err(_)=>return error(STATUS_ERROR,"verified live browse owner unavailable"),
    };
    match ipc::call_browse_observe_async(&observation,request.clone(),None).await{
        Ok(Outcome::Reply(Disposition::Observed{mut snapshot}))=>{
            if bind_owner_browse_snapshot(&mut snapshot,&request,flags).is_err(){
                return error(STATUS_ERROR,"owner browse observation scope or epoch changed");
            }
            serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"owner browse observation unavailable"))
        }
        Ok(Outcome::Reply(Disposition::StaleEpoch|Disposition::StaleWorkspaceGeneration))=>
            error(STATUS_ERROR,"owner browse generation changed; reopen and refresh"),
        Ok(Outcome::Reply(Disposition::SupersededOrCancelled)|Outcome::Cancelled)=>
            error(STATUS_ERROR,"owner browse observation superseded or cancelled"),
        Ok(Outcome::UnknownAfterDispatch)=>
            error(STATUS_ERROR,"owner browse observation interrupted; reopen and inspect"),
        _=>error(STATUS_ERROR,"owner asynchronous browse observation unavailable; no synchronous fallback"),
    }
}

fn parse_processor_policy_request(payload:&[u8])->std::result::Result<ProcessorPolicyRequest,Response>{
    let req:ProcessorPolicyRequest=serde_json::from_slice(payload)
        .map_err(|e|error(STATUS_BAD_REQUEST,format!("invalid processor-policy JSON request: {e}")))?;
    if let Err(e) = (|| -> Result<()> {
        ensure!(!req.root.trim().is_empty(), "processor-policy root is empty");
        ensure!(!req.state.trim().is_empty(), "processor-policy state is empty");
        validate_opt_str_field(&req.root, MAX_PATH_BYTES, "root path")?;
        validate_opt_str_field(&req.state, MAX_PATH_BYTES, "state path")?;
        if let Some(ref s) = req.storage {
            validate_opt_str_field(s, MAX_PATH_BYTES, "storage path")?;
        }
        if let Some(ref t) = req.target {
            validate_opt_str_field(t, MAX_PATH_BYTES, "target path")?;
        }
        if let Some(ref p) = req.path {
            validate_opt_str_field(p, MAX_PATH_BYTES, "rule path")?;
        }
        Ok(())
    })() {
        return Err(error(STATUS_BAD_REQUEST, format!("{e:#}")));
    }
    Ok(req)
}
fn dispatch_processor_policy(payload:&[u8])->Response{
    match parse_processor_policy_request(payload){Ok(req)=>dispatch_processor_policy_request(req),Err(response)=>response}
}
fn dispatch_processor_policy_request(req:ProcessorPolicyRequest)->Response{
    #[cfg(not(windows))]
    {
        let _ = req;
        error(STATUS_ERROR, "processor-policy IPC is only supported on Windows")
    }
    #[cfg(windows)]
    {
        use crate::managed_local_profile::processor_policy_control as ppc;

        let root = Path::new(req.root.trim());
        let state = Path::new(req.state.trim());
        let storage = req.storage.as_deref().and_then(opt_path);
        let target = req.target.as_deref().and_then(opt_non_empty);
        let action = req.action.trim().to_ascii_lowercase();
        if req.browse_observe.is_some(){
            // Explicit new-contract traffic is never retried on the legacy
            // synchronous policy/mutation endpoint, including on HOLD.
            return dispatch_owner_browse(&req,&action);
        }
        // This process is a standalone desktop IPC server, not the actual
        // provider Workspace writer. Root/state/path strings are not owner
        // authority. Keep inspection available; mutations must be handed to
        // the running verified owner or a qualified disconnected editor.
        if matches!(action.as_str(), "set-default" | "set-rule" | "remove-rule") {
            return error(STATUS_ERROR, "processor policy edit held: verified workspace writer required");
        }
        if matches!(action.as_str(),"history-observe"|"recycle-observe"|"initialize-owner-policy"|"checksum-compatibility-observe"|"checksum-compatibility-set"|"initial-route-observe"|"initial-route-preview"|"initial-route-confirm"|"qualification-preview"|"qualification-confirm"|"management-policy-preview"|"management-policy-confirm"|"recycle-list"|"recycle-list-members"|"recycle-preview-group"|"recycle-preview-restore"|"recycle-restore"|"recycle-preview-permanent-delete"|"recycle-permanent-delete"|"recycle-preview-empty"|"recycle-empty"|"history-preview-purge"|"history-purge"|"history-list-versions"|"history-preview-version"){
            use crate::owner_control_ipc::{PolicyClientOutcome,PolicyResult};
            return match forward_owner_management_observation(&req,&action){
                Ok(PolicyClientOutcome::Reply(PolicyResult::HistoryObserved{snapshot})) if matches!(action.as_str(),"history-observe"|"history-preview-purge"|"history-list-versions"|"history-preview-version")=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"owner observation unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::HistoryPurged{receipt})) if action=="history-purge"&&req.history_preview_token.as_deref()==Some(receipt.preview_token.as_str())=>serde_json::to_vec(&receipt).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"history terminal receipt unavailable; inspect; do not retry")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::RecycleObserved{snapshot})) if matches!(action.as_str(),"recycle-observe"|"recycle-list"|"recycle-list-members"|"recycle-preview-group"|"recycle-preview-restore"|"recycle-preview-permanent-delete"|"recycle-preview-empty")=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"owner observation unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::RecycleApplied{receipt})) if req.recycle_origin==Some(receipt.origin)&&req.recycle_preview_token.as_deref()==Some(receipt.preview_token.as_str())&&match action.as_str(){
                    "recycle-restore"=>receipt.operation==crate::owner_control_ipc::RecycleMutationOperation::Restore,
                    "recycle-permanent-delete"=>receipt.operation==crate::owner_control_ipc::RecycleMutationOperation::PermanentDelete,
                    "recycle-empty"=>receipt.operation==crate::owner_control_ipc::RecycleMutationOperation::Empty,_=>false
                }=>serde_json::to_vec(&receipt).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"recycle terminal receipt unavailable; inspect; do not retry")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::QualificationPreviewed{snapshot})) if action=="qualification-preview"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"qualification preview unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::QualificationCompleted{snapshot})) if action=="qualification-confirm"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"qualification outcome unknown; inspect actual owner")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::ManagementPolicyPreviewed{snapshot})) if action=="management-policy-preview"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"management policy preview unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::ManagementPolicyApplied{snapshot})) if action=="management-policy-confirm"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"management policy outcome unknown; inspect actual owner")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::InitialRouteObserved{snapshot})) if action=="initial-route-observe"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"initial route observation unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::InitialRoutePreviewed{snapshot})) if action=="initial-route-preview"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"initial route preview unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::InitialRouteApplied{snapshot})) if action=="initial-route-confirm"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"initial route settlement outcome unknown; inspect actual owner, do not retry")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::ChecksumCompatibilityObserved{snapshot})) if action=="checksum-compatibility-observe"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"checksum preference observation unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::Applied{snapshot})) if action=="checksum-compatibility-set"||action=="initialize-owner-policy"=>serde_json::to_vec(&snapshot).map(ok).unwrap_or_else(|_|error(STATUS_ERROR,"owner seed receipt unavailable")),
                Ok(PolicyClientOutcome::Reply(PolicyResult::UnknownAfterAttempt)|PolicyClientOutcome::UnknownAfterDispatch)=>error(STATUS_ERROR,"owner outcome unknown; reopen and inspect, do not retry automatically"),
                _=>error(STATUS_ERROR,"verified live workspace owner unavailable or generation changed"),
            };
        }
        let desktop = Some(ppc::DesktopEdit { wps_key_ready: req.wps_key_ready });

        let result: Result<serde_json::Value> = match action.as_str() {
            "get" | "inspect" => ppc::workspace_explorer_policy_get_with_storage(root, state, storage, target),
            "set-default" => (|| -> Result<serde_json::Value> {
                let comp_raw = req
                    .compression
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("compression is required for set-default")?;
                let comp = match ppc::CompressionChoice::parse(comp_raw)? {
                    ppc::CompressionChoice::Set(c) => c,
                    ppc::CompressionChoice::Inherit => bail!("default compression cannot be inherit"),
                };
                let crypt_raw = req
                    .content_crypt
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("content_crypt is required for set-default")?;
                let crypt = ppc::TriBoolChoice::parse(crypt_raw)?
                    .into_option()
                    .ok_or_else(|| anyhow::anyhow!("default content_crypt cannot be inherit"))?;
                let prev_raw = req.self_preview.as_deref().and_then(opt_non_empty).unwrap_or("off");
                let prev = ppc::TriBoolChoice::parse(prev_raw)?
                    .into_option()
                    .ok_or_else(|| anyhow::anyhow!("default self_preview cannot be inherit"))?;
                let split_raw = req.split_mode.as_deref().and_then(opt_non_empty).unwrap_or("off");
                let threshold_bytes = ppc::resolve_split_byte_arg(
                    req.threshold_bytes,
                    req.threshold_mib,
                    "split threshold",
                )?;
                let part_bytes = ppc::resolve_split_byte_arg(
                    req.part_bytes,
                    req.part_mib,
                    "split part size",
                )?;
                let sp = match ppc::SplitChoice::parse(split_raw, threshold_bytes, part_bytes)? {
                    ppc::SplitChoice::Set(s) => s,
                    ppc::SplitChoice::Inherit => bail!("default split cannot be inherit"),
                };
                let pack_raw = req.pack.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let pack = ppc::TriBoolChoice::parse(pack_raw)?;
                ppc::desktop_set_default(
                    root,
                    state,
                    storage,
                    ppc::ProcessorDefaultEditInput {
                        compression_level: req.compression_level,
                        expected_revision: req.expected_revision.unwrap_or(0),
                        expected_split_revision: req.expected_split_revision.unwrap_or(0),
                        compression: comp,
                        content_crypt: crypt,
                        self_preview: prev,
                        split: sp,
                    },
                    pack,
                    target,
                    desktop,
                )
            })(),
            "set-rule" => (|| -> Result<serde_json::Value> {
                let kind_raw = req
                    .kind
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("kind is required for set-rule")?;
                let path_raw = req
                    .path
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("path is required for set-rule")?;
                let comp_raw = req.compression.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let crypt_raw = req.content_crypt.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let pack_raw = req.pack.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let prev_raw = req.self_preview.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let split_raw = req.split_mode.as_deref().and_then(opt_non_empty).unwrap_or("inherit");
                let threshold_bytes = ppc::resolve_split_byte_arg(
                    req.threshold_bytes,
                    req.threshold_mib,
                    "split threshold",
                )?;
                let part_bytes = ppc::resolve_split_byte_arg(
                    req.part_bytes,
                    req.part_mib,
                    "split part size",
                )?;
                ppc::desktop_set_rule(
                    root,
                    state,
                    storage,
                    ppc::ProcessorRuleEditInput {
                        compression_level: req.compression_level,
                        expected_revision: req.expected_revision.unwrap_or(0),
                        expected_split_revision: req.expected_split_revision.unwrap_or(0),
                        kind: ppc::parse_rule_kind(kind_raw)?,
                        path: path_raw.to_owned(),
                        compression: ppc::CompressionChoice::parse(comp_raw)?,
                        content_crypt: ppc::TriBoolChoice::parse(crypt_raw)?,
                        self_preview: ppc::TriBoolChoice::parse(prev_raw)?,
                        split: ppc::SplitChoice::parse(split_raw, threshold_bytes, part_bytes)?,
                    },
                    ppc::TriBoolChoice::parse(pack_raw)?,
                    target,
                    desktop,
                )
            })(),
            "remove-rule" => (|| -> Result<serde_json::Value> {
                let kind_raw = req
                    .kind
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("kind is required for remove-rule")?;
                let path_raw = req
                    .path
                    .as_deref()
                    .and_then(opt_non_empty)
                    .context("path is required for remove-rule")?;
                ppc::desktop_remove_rule(
                    root,
                    state,
                    storage,
                    req.expected_revision.unwrap_or(0),
                    req.expected_split_revision.unwrap_or(0),
                    ppc::parse_rule_kind(kind_raw)?,
                    path_raw,
                    target,
                    desktop,
                )
            })(),
            "reconcile-directory" => ppc::desktop_reconcile_directory(root, state, storage, target),
            other => return error(STATUS_BAD_REQUEST, format!("unsupported processor-policy action '{other}'")),
        };

        match result.and_then(|v| serde_json::to_vec(&v).context("serialize processor-policy response")) {
            Ok(bytes) => ok(bytes),
            Err(e) => error(STATUS_ERROR, format!("{e:#}")),
        }
    }
}

fn default_wps_max_depth() -> usize {
    8
}
fn default_wps_max_nodes() -> usize {
    2000
}

#[derive(Deserialize)]
struct WpsInspectRequest {
    storage: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default = "default_wps_max_depth")]
    max_depth: usize,
    #[serde(default = "default_wps_max_nodes")]
    max_nodes: usize,
    #[serde(default, alias = "group_id")]
    parent_group: Option<i64>,
    #[serde(default)]
    parent_id: Option<i64>,
    #[serde(default)]
    parent_path: Option<String>,
}

fn dispatch_wps_inspect(payload: &[u8]) -> Response {
    let req: WpsInspectRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => return error(STATUS_BAD_REQUEST, format!("invalid wps-inspect JSON request: {e}")),
    };
    if let Err(e) = (|| -> Result<()> {
        ensure!(!req.storage.trim().is_empty(), "wps-inspect storage path is empty");
        validate_opt_str_field(&req.storage, MAX_PATH_BYTES, "storage path")?;
        if let Some(ref s) = req.state {
            validate_opt_str_field(s, MAX_PATH_BYTES, "state path")?;
        }
        if let Some(ref p) = req.parent_path {
            validate_opt_str_field(p, MAX_PATH_BYTES, "parent_path")?;
        }
        ensure!(req.max_depth <= 64, "wps-inspect max_depth exceeds bound");
        ensure!(req.max_nodes <= 20_000, "wps-inspect max_nodes exceeds bound");
        Ok(())
    })() {
        return error(STATUS_BAD_REQUEST, format!("{e:#}"));
    }

    let result = (|| -> Result<Vec<u8>> {
        let config = crate::remote_store::Config::read(Path::new(req.storage.trim()))?;
        let parent_path = req.parent_path.as_deref().unwrap_or("");
        let wants_children = req
            .mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("children"))
            || req.parent_group.is_some()
            || req.parent_id.is_some()
            || !parent_path.is_empty();
        let value = if wants_children {
            let group = req.parent_group.ok_or_else(|| {
                anyhow::anyhow!("parent_group is required when parent_id, parent_path, or mode=children is given")
            })?;
            let pid = req.parent_id.unwrap_or(0);
            ensure!(pid >= 0, "parent_id must be zero or a positive WPS file id");
            crate::wps::ops::inspect_children(&config, group, pid, parent_path, req.max_depth, req.max_nodes)?
        } else {
            crate::wps::ops::inspect(&config, req.max_depth, req.max_nodes)?
        };
        serde_json::to_vec(&value).context("serialize wps-inspect response")
    })();

    match result {
        Ok(bytes) => ok(bytes),
        Err(e) => error(STATUS_ERROR, format!("{e:#}")),
    }
}

fn ipc_saved_card_test_guard(backend: &str, write: bool, mode: Option<&str>) -> Result<bool> {
    match mode {
        None => Ok(false),
        Some("wps") => {
            ensure!(backend == "wps" && !write, "Saved WPS card requires read-only WPS verification");
            Ok(true)
        }
        Some("onedrive") => {
            ensure!(backend == "onedrive" && !write, "Saved OneDrive card requires read-only OneDrive verification");
            Ok(true)
        }
        Some("google-drive") => {
            ensure!(backend == "google-drive" && !write, "Saved Google Drive card requires read-only Google Drive verification");
            Ok(true)
        }
        Some("other") => {
            ensure!(backend != "onedrive", "Use the OneDrive connection test for this configuration");
            ensure!(
                !matches!(backend, "wps" | "google-drive") && write,
                "Saved storage card does not authorize WPS or Google Drive writes"
            );
            Ok(false)
        }
        Some(_) => bail!("Unsupported saved-card verification mode"),
    }
}

#[derive(Deserialize)]
struct CliJsonRpcRequest {
    #[serde(alias = "command")]
    op: String,
    #[serde(default)]
    params: serde_json::Value,
    #[serde(default)]
    secret: Option<String>,
}

#[cfg(windows)]
fn classify_explorer_icon_report(r: &crate::cloud::SyncRootQueryReport) -> &'static str {
    if !r.cf_owned {
        return "cf_not_owned";
    }
    if let Some(status) = r.cf_provider_status {
        if status == 0xC0000002 {
            return "provider_error";
        }
        if status == 0xC0000001 || status == 0xC0000003 {
            return "provider_disconnected";
        }
    }
    if !r.registry_present {
        return "registry_missing";
    }
    if !r.by_id_found || !r.by_folder_found {
        return "winrt_lookup_failed";
    }
    if !r.icon_resource_valid {
        return "icon_resource_invalid";
    }
    let expected = r.expected_id.to_ascii_lowercase();
    let fqid = r.shell_fqid.to_ascii_lowercase();
    if fqid.is_empty() || !(fqid == expected || fqid.starts_with(&format!("{expected}!"))) {
        return "shell_fqid_missing";
    }
    "healthy"
}

fn dispatch_cli_json_rpc(payload: &[u8]) -> Response {
    let req: CliJsonRpcRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => return error(STATUS_BAD_REQUEST, format!("invalid cli-json-rpc request: {e}")),
    };
    let _transient_secret = req.secret.map(Zeroizing::new);
    let op = req.op.trim().to_ascii_lowercase();
    let params = &req.params;

    let req_str = |key: &str| -> Result<String> {
        let s = params
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .with_context(|| format!("missing required string parameter '{key}'"))?;
        validate_opt_str_field(s, MAX_PATH_BYTES, key)?;
        Ok(s.to_owned())
    };
    let opt_str = |key: &str| -> Result<Option<String>> {
        match params.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => {
                let s = v.as_str().with_context(|| format!("parameter '{key}' must be a string"))?;
                validate_opt_str_field(s, MAX_PATH_BYTES, key)?;
                Ok(opt_non_empty(s).map(str::to_owned))
            }
        }
    };

    let result: Result<serde_json::Value> = match op.as_str() {
        "ping" => Ok(serde_json::json!({
            "ok": true,
            "protocol_version": PROTOCOL_VERSION,
            "max_concurrent_clients": MAX_CONCURRENT_CLIENTS,
            "ops": [
                OP_MOUNT_STATUS,
                OP_SHELL_LOOKUP,
                OP_STORAGE_USAGE,
                OP_QUIT,
                OP_STORAGE_USAGE_V2,
                OP_PROCESSOR_POLICY,
                OP_WPS_INSPECT,
                OP_CLI_JSON_RPC,
                OP_KEY_BACKUP
            ]
        })),
        "mount-unmount" | "unmount" => (|| -> Result<serde_json::Value> {
            let mountpoint = req_str("mountpoint")?;
            crate::vfs_mount::run_unmount(crate::vfs_mount::UnmountArgs {
                mountpoint: mountpoint.clone(),
                json: true,
            })?;
            Ok(serde_json::json!({"ok": true, "mountpoint": mountpoint}))
        })(),
        "storage-test" => (|| -> Result<serde_json::Value> {
            let storage = req_str("storage")?;
            let write = params.get("write").and_then(|v| v.as_bool()).unwrap_or(false);
            let saved_card_mode = opt_str("saved_card_mode")?;
            let config = crate::remote_store::Config::read(Path::new(&storage))?;
            let saved_readonly = ipc_saved_card_test_guard(&config.backend, write, saved_card_mode.as_deref())?;
            if config.backend == "onedrive" {
                crate::onedrive::Drive::open(&config)?.connection_test(write)?;
            } else if config.backend == "google-drive" {
                ensure!(!write, "Google Drive storage-test is read-only. Omit --write.");
                crate::google_drive::test_connection(&config)?;
            } else if saved_readonly {
                crate::wps::ops::saved_card_readonly_connection_test(&config)?;
            } else if config.backend == "wps" {
                crate::wps::ops::connection_test(&config, write)?;
            } else {
                let store = config.open()?;
                store.list("")?;
                if write {
                    let path = format!(".cloudsync-connection-test-{}", crate::model::new_id());
                    let bytes = b"CloudSync storage connection test";
                    let check = (|| -> Result<()> {
                        store.put_bytes(&path, bytes)?;
                        ensure!(
                            store.read_all(&path)?.as_slice() == bytes,
                            "storage connection test read-back differs"
                        );
                        Ok(())
                    })();
                    let cleanup = store.delete_file(&path);
                    check?;
                    cleanup?;
                }
            }
            Ok(serde_json::json!({"ok": true, "backend": config.backend, "write": write}))
        })(),
        "wps-test-status" => (|| -> Result<serde_json::Value> {
            let storage = req_str("storage")?;
            let name = req_str("name")?;
            let config = crate::remote_store::Config::read(Path::new(&storage))
                .map_err(|_| anyhow::anyhow!("WPS test status unknown (configuration unavailable)"))?;
            let status = crate::wps::ops::connection_test_status(&config, &name)?;
            Ok(serde_json::json!({"ok": true, "status": status}))
        })(),
        "wps-inspect-pending" => {
            #[cfg(windows)]
            {
                (|| -> Result<serde_json::Value> {
                    let root = req_str("root")?;
                    let state = req_str("state")?;
                    let inspect = params.get("inspect").and_then(|v| v.as_bool()).unwrap_or(true);
                    let max_bytes = params
                        .get("max_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1073741824);
                    let out = crate::wps::sync::inspect_local_replace_pending(
                        Path::new(&root),
                        Path::new(&state),
                        inspect,
                        max_bytes,
                    )?;
                    serde_json::to_value(out).context("serialize wps-inspect-pending result")
                })()
            }
            #[cfg(not(windows))]
            {
                Err(anyhow::anyhow!("wps-inspect-pending is only supported on Windows"))
            }
        }
        "direct-selection-list" => (|| -> Result<serde_json::Value> {
            use crate::direct_remote_selection::{DirectFolderQuery, DirectRemoteSelectionSession};
            let root = PathBuf::from(req_str("root")?);
            let state = PathBuf::from(req_str("state")?);
            let storage = opt_str("storage")?;
            let search = opt_str("search")?.unwrap_or_default();
            let page_size = params
                .get("page_size")
                .and_then(|v| v.as_u64())
                .unwrap_or(200)
                .clamp(1, 2000) as usize;
            let all_pages = params.get("all_pages").and_then(|v| v.as_bool()).unwrap_or(false);
            let initial_continuation = opt_str("continuation")?.unwrap_or_default();
            let cfg = storage
                .as_deref()
                .map(|p| crate::remote_store::Config::read(Path::new(p)))
                .transpose()?;
            let mut session = DirectRemoteSelectionSession::open(&root, &state, cfg.as_ref())?;
            let binding = session.binding().clone();
            let parent_cursor = session.root_node().cursor.clone();
            if !all_pages {
                let page = session.load(
                    &binding,
                    DirectFolderQuery {
                        parent_cursor,
                        continuation: initial_continuation,
                        search,
                        page_size: Some(page_size),
                    },
                )?;
                serde_json::to_value(page).context("serialize direct-selection page")
            } else {
                let mut continuation = initial_continuation;
                let mut entries = Vec::new();
                let mut pages_fetched = 0usize;
                loop {
                    let page = session.load(
                        &binding,
                        DirectFolderQuery {
                            parent_cursor: parent_cursor.clone(),
                            continuation,
                            search: search.clone(),
                            page_size: Some(page_size),
                        },
                    )?;
                    pages_fetched += 1;
                    entries.extend(page.entries);
                    if page.continuation.is_empty() || pages_fetched >= 256 {
                        break;
                    }
                    continuation = page.continuation;
                }
                Ok(serde_json::json!({
                    "binding": binding,
                    "search": search,
                    "pages_fetched": pages_fetched,
                    "total_entries": entries.len(),
                    "entries": entries
                }))
            }
        })(),
        "shell-exclude" => (|| -> Result<serde_json::Value> {
            let path = req_str("path")?;
            let include = params.get("include").and_then(|v| v.as_bool()).unwrap_or(false);
            let report_refresh = params.get("report_refresh").and_then(|v| v.as_bool()).unwrap_or(false);
            let registry = Registry::user()?;
            if report_refresh {
                serde_json::to_value(registry.exclude_report(Path::new(&path), !include)?)
                    .context("serialize shell-exclude report")
            } else {
                serde_json::to_value(registry.exclude(Path::new(&path), !include)?)
                    .context("serialize shell-exclude result")
            }
        })(),
        "shell-exclude-batch" => (|| -> Result<serde_json::Value> {
            let include = params.get("include").and_then(|v| v.as_bool()).unwrap_or(false);
            let arr = params
                .get("paths")
                .and_then(|v| v.as_array())
                .context("parameter 'paths' must be an array")?;
            ensure!(!arr.is_empty() && arr.len() <= 512, "parameter 'paths' must have 1..=512 entries");
            let registry = Registry::user()?;
            let mut succeeded = 0u32;
            let mut failed = 0u32;
            let mut effective_excluded_count = 0u32;
            let mut refresh_requested = false;
            let mut first_error: Option<String> = None;
            for item in arr {
                let raw = match item.as_str() {
                    Some(s) if !s.is_empty() && s.len() <= MAX_PATH_BYTES => s,
                    _ => {
                        failed = failed.saturating_add(1);
                        if first_error.is_none() {
                            first_error = Some("invalid path entry".into());
                        }
                        continue;
                    }
                };
                match registry.exclude_report(Path::new(raw), !include) {
                    Ok(rep) => {
                        succeeded = succeeded.saturating_add(1);
                        if rep.effective_excluded == Some(true) {
                            effective_excluded_count = effective_excluded_count.saturating_add(1);
                        }
                        if rep.refresh_requested {
                            refresh_requested = true;
                        }
                    }
                    Err(e) => {
                        failed = failed.saturating_add(1);
                        if first_error.is_none() {
                            first_error = Some(format!("{e:#}"));
                        }
                    }
                }
            }
            Ok(serde_json::json!({
                "ok": failed == 0,
                "succeeded": succeeded,
                "failed": failed,
                "effective_excluded_count": effective_excluded_count,
                "refresh_requested": refresh_requested,
                "first_error": first_error,
            }))
        })(),
        "shell-hydration" => {
            #[cfg(windows)]
            {
                (|| -> Result<serde_json::Value> {
                    use crate::cloud::{apply_shell_hydration_batch, ShellHydrationAction};
                    let action_raw = req_str("action")?;
                    let action = match action_raw.as_str() {
                        "free-space" => ShellHydrationAction::FreeSpace,
                        "download-device" => ShellHydrationAction::DownloadToDevice,
                        "always-keep" => ShellHydrationAction::AlwaysKeep,
                        other => bail!("unsupported shell-hydration action '{other}'"),
                    };
                    let arr = params
                        .get("paths")
                        .and_then(|v| v.as_array())
                        .context("parameter 'paths' must be an array")?;
                    ensure!(!arr.is_empty() && arr.len() <= 512, "parameter 'paths' must have 1..=512 entries");
                    let mut paths = Vec::with_capacity(arr.len());
                    for item in arr {
                        let raw = item
                            .as_str()
                            .context("parameter 'paths' entries must be strings")?;
                        validate_opt_str_field(raw, MAX_PATH_BYTES, "paths[]")?;
                        ensure!(!raw.is_empty(), "parameter 'paths' contains an empty path");
                        paths.push(PathBuf::from(raw));
                    }
                    let report = apply_shell_hydration_batch(&paths, action);
                    serde_json::to_value(report).context("serialize shell-hydration report")
                })()
            }
            #[cfg(not(windows))]
            {
                Err(anyhow::anyhow!("shell-hydration is only supported on Windows"))
            }
        }
        "explorer-icon-diagnose" => {
            #[cfg(windows)]
            {
                (|| -> Result<serde_json::Value> {
                    let root = req_str("root")?;
                    let report = crate::cloud::shell_query_sync_root(Path::new(&root))?;
                    let diagnosis = classify_explorer_icon_report(&report);
                    Ok(serde_json::json!({
                        "ok": true,
                        "diagnosis": diagnosis,
                        "report": report,
                    }))
                })()
            }
            #[cfg(not(windows))]
            {
                Err(anyhow::anyhow!("explorer-icon-diagnose is only supported on Windows"))
            }
        }
        "explorer-icon-repair" => {
            #[cfg(windows)]
            {
                (|| -> Result<serde_json::Value> {
                    let root = req_str("root")?;
                    let force = params.get("force").and_then(|v| v.as_bool()).unwrap_or(true);
                    let root_path = Path::new(&root);
                    let (hr_code, repaired_flags) = crate::cloud::verify_and_repair_explorer_sync_root(root_path, force);
                    let report = crate::cloud::shell_query_sync_root(root_path).ok();
                    let diagnosis = report
                        .as_ref()
                        .map(classify_explorer_icon_report)
                        .unwrap_or("query_failed");
                    let hr_u32 = hr_code as u32;
                    let needs_elevation = hr_u32 == 0x80070005u32;
                    let provider_disconnected = hr_code == 1;
                    Ok(serde_json::json!({
                        "ok": hr_code == 0,
                        "repaired": hr_code == 0 && repaired_flags != 0,
                        "repaired_flags": repaired_flags,
                        "needs_elevation": needs_elevation,
                        "provider_disconnected": provider_disconnected,
                        "hresult": format!("0x{hr_u32:08X}"),
                        "diagnosis": diagnosis,
                        "report": report,
                    }))
                })()
            }
            #[cfg(not(windows))]
            {
                Err(anyhow::anyhow!("explorer-icon-repair is only supported on Windows"))
            }
        }
        "check-update" => (|| -> Result<serde_json::Value> {
            let desktop = req_str("desktop")?;
            let download = params.get("download").and_then(|v| v.as_bool()).unwrap_or(false);
            let out = crate::update::check(Path::new(&desktop), download)?;
            serde_json::to_value(out).context("serialize check-update result")
        })(),
        other => return error(STATUS_BAD_REQUEST, format!("unsupported cli-json-rpc operation '{other}'")),
    };

    match result.and_then(|v| serde_json::to_vec(&v).context("serialize cli-json-rpc response")) {
        Ok(bytes) => ok(bytes),
        Err(e) => error(STATUS_ERROR, format!("{e:#}")),
    }
}

/// The pipe server runs synchronous callers inside a transfer coroutine.
/// Direct synchronous callers use the outer runtime boundary.
pub fn dispatch(op: u8, payload: &[u8]) -> Response {
    match op {
        OP_MOUNT_STATUS => {
            if let Err(e) = Decoder::new(payload).finish() {
                return error(STATUS_BAD_REQUEST, e.to_string());
            }
            let dir = status::state_dir();
            let (mounts, stale) = status::live_snapshot(&dir);
            match encode_mount_status(status::now_unix(), &mounts, &stale) {
                Ok(p) => ok(p),
                Err(e) => error(STATUS_ERROR, format!("{e:#}")),
            }
        }
        OP_SHELL_LOOKUP => match read_single_path(payload) {
            Err(e) => error(STATUS_BAD_REQUEST, format!("{e:#}")),
            Ok(path) => match Registry::user().and_then(|r| r.select(Path::new(&path))) {
                Ok(selection) => match encode_shell_selection(&selection) {
                    Ok(p) => ok(p),
                    Err(e) => error(STATUS_ERROR, format!("{e:#}")),
                },
                Err(e) => error(STATUS_ERROR, format!("{e:#}")),
            },
        },
        OP_STORAGE_USAGE => match read_single_path(payload) {
            Err(e) => error(STATUS_BAD_REQUEST, format!("{e:#}")),
            Ok(root) => {
                // Local-volume report only (legacy v1 binary schema).
                let report = capacity::report(Some(Path::new(&root)), None);
                match encode_storage_usage(&report) {
                    Ok(p) => ok(p),
                    Err(e) => error(STATUS_ERROR, format!("{e:#}")),
                }
            }
        },
        OP_STORAGE_USAGE_V2 => dispatch_storage_usage_v2(payload),
        OP_PROCESSOR_POLICY => dispatch_processor_policy(payload),
        OP_WPS_INSPECT => dispatch_wps_inspect(payload),
        OP_CLI_JSON_RPC => dispatch_cli_json_rpc(payload),
        other => error(STATUS_UNKNOWN_OP, format!("unsupported IPC operation {other}")),
    }
}

/// Encode a payload for a path-carrying request (`shell_lookup`, `storage_usage`).
pub fn encode_path_request(path: &str) -> Result<Vec<u8>> {
    ensure!(!path.is_empty(), "IPC path is empty");
    ensure!(path.len() <= MAX_PATH_BYTES, "IPC path is too long");
    ensure!(!path.contains('\0'), "IPC path contains a NUL byte");
    Ok(path_payload(path))
}

// ---------------------------------------------------------------------------
// Server.
// ---------------------------------------------------------------------------

fn validate_pipe_name(name: &str) -> Result<()> {
    ensure!(name.starts_with(r"\\.\pipe\"), "IPC pipe name must start with \\\\.\\pipe\\");
    let suffix = &name[r"\\.\pipe\".len()..];
    ensure!(suffix.len() >= 8 && suffix.len() <= 200, "IPC pipe name suffix has an invalid length");
    ensure!(
        suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "IPC pipe name suffix contains invalid characters"
    );
    Ok(())
}

#[cfg(windows)]
fn create_pipe_instance(pipe_name: &str, first: bool) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    ServerOptions::new()
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .max_instances(MAX_CONCURRENT_CLIENTS + 16)
        .create(pipe_name)
}

#[cfg(windows)]
async fn serve_pipe(pipe_name: &str, once: bool) -> Result<()> {
    use tokio::sync::{Notify, Semaphore};
    use tokio::task::JoinSet;

    validate_pipe_name(pipe_name)?;
    // first_pipe_instance(true): fail instead of attaching to a pre-existing
    // pipe with the same random name.
    let mut server = create_pipe_instance(pipe_name, true)
        .with_context(|| format!("create named pipe {pipe_name}"))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let mut tasks = JoinSet::new();

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        // Reap finished connection tasks opportunistically.
        while tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            p = permits.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = shutdown_notify.notified() => break,
        };
        if shutdown.load(Ordering::Acquire) {
            drop(permit);
            break;
        }

        let accepted = tokio::select! {
            res = server.connect() => res,
            _ = shutdown_notify.notified() => {
                drop(permit);
                break;
            }
        };
        accepted.context("accept IPC client")?;

        if once {
            let _ = serve_connection(&mut server, &shutdown, &shutdown_notify).await;
            drop(permit);
            break;
        }

        // Create the next listening instance BEFORE spawning the accepted
        // client so concurrent channels can connect with zero gap.
        let next = create_pipe_instance(pipe_name, false)
            .context("create next named pipe instance")?;
        let mut conn = server;
        server = next;

        let conn_shutdown = Arc::clone(&shutdown);
        let conn_notify = Arc::clone(&shutdown_notify);
        tasks.spawn(async move {
            let _permit = permit;
            let _ = serve_connection(&mut conn, &conn_shutdown, &conn_notify).await;
        });
    }

    drop(server);
    let drain = async {
        while tasks.join_next().await.is_some() {}
    };
    if tokio::time::timeout(Duration::from_secs(2), drain).await.is_err() {
        tasks.shutdown().await;
    }
    Ok(())
}

#[cfg(windows)]
async fn serve_connection(
    conn: &mut tokio::net::windows::named_pipe::NamedPipeServer,
    shutdown: &Arc<AtomicBool>,
    shutdown_notify: &Arc<tokio::sync::Notify>,
) -> Result<bool> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(true);
        }
        let mut header = [0u8; HEADER_LEN];
        let read_res = tokio::select! {
            res = conn.read_exact(&mut header) => res,
            _ = shutdown_notify.notified() => return Ok(true),
        };
        if let Err(e) = read_res {
            return match e.kind() {
                std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset => Ok(false),
                _ => Err(e).context("read IPC request header"),
            };
        }
        let header = match decode_request_header(&header) {
            Ok(h) => h,
            Err(e) => {
                let resp = error(STATUS_BAD_REQUEST, format!("{e:#}"));
                if let Ok(frame) = encode_response_frame(0, &resp) {
                    let _ = conn.write_all(&frame).await;
                    let _ = conn.flush().await;
                }
                return Ok(false);
            }
        };
        let mut payload = Zeroizing::new(vec![0u8; header.payload_len]);
        if header.payload_len > 0 {
            conn.read_exact(payload.as_mut_slice())
                .await
                .context("read IPC request payload")?;
        }
        if header.op == OP_QUIT {
            if !payload.is_empty() {
                let resp = error(STATUS_BAD_REQUEST, "quit payload must be empty");
                if let Ok(frame) = encode_response_frame(header.op, &resp) {
                    let _ = conn.write_all(&frame).await;
                    let _ = conn.flush().await;
                }
                return Ok(false);
            }
            shutdown.store(true, Ordering::Release);
            shutdown_notify.notify_waiters();
            let frame = encode_response_frame(header.op, &ok(Vec::new()))?;
            conn.write_all(&frame).await.context("write IPC quit response")?;
            let _ = conn.flush().await;
            return Ok(true);
        }
        let op = header.op;
        if op == OP_KEY_BACKUP {
            let frame = private_backup_frame(payload).await?;
            conn.write_all(&frame).await.context("write private IPC response")?;
            drop(frame);
            conn.flush().await.context("flush private IPC response")?;
            continue;
        }
        let response=if op==OP_PROCESSOR_POLICY{
            match parse_processor_policy_request(payload.as_slice()){
                Err(response)=>response,
                Ok(req) if req.browse_observe.is_some()=>{
                    // A typed request has exactly one fresh owner proof and
                    // one async owner pipe. No indexed visitor slot is held
                    // for the long sweep; closing this GUI handle drops the
                    // owner pipe and cancels only that observation.
                    let action=req.action.trim().to_ascii_lowercase();
                    let mut disconnect=[0u8;1];
                    tokio::select!{
                        response=dispatch_owner_browse_async(&req,&action)=>response,
                        _=conn.read(&mut disconnect)=>return Ok(false),
                        _=shutdown_notify.notified()=>return Ok(true),
                    }
                }
                Ok(req)=>crate::transfer::dispatch::indexed(move||dispatch_processor_policy_request(req)).await
                    .unwrap_or_else(|e|error(STATUS_ERROR,format!("IPC worker task failed: {e}"))),
            }
        }else{
            let job=move||dispatch(op,payload.as_slice());
            // Preserve the existing fast/ordinary/mutation routing.
            let task=if op==OP_MOUNT_STATUS{crate::transfer::dispatch::spawn(job)}
                else{crate::transfer::dispatch::indexed(job)};
            task.await.unwrap_or_else(|e|error(STATUS_ERROR,format!("IPC worker task failed: {e}")))
        };
        let frame = encode_response_frame(op, &response)?;
        conn.write_all(&frame).await.context("write IPC response")?;
        conn.flush().await.context("flush IPC response")?;
    }
}

#[cfg(any(windows, test))]
pub(crate) async fn private_backup_frame(payload: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let output = crate::key_backup::dispatch(payload).await;
    let (status, bytes) = match &output {
        Some(data) => (STATUS_OK, data.as_slice()),
        None => (STATUS_ERROR, b"key-backup-failed".as_slice()),
    };
    Ok(Zeroizing::new(encode_response_bytes(OP_KEY_BACKUP, status, bytes)?))
}

// The '!' delimiter cannot occur in a caller-supplied IPC name (including
// legacy servers). This separate, local-only endpoint proves a process role
// for the retirement census. It never carries requests, paths or credentials.
#[cfg(windows)]
fn advertise_query_role(listeners: &mut tokio::task::JoinSet<()>) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    use tokio::net::windows::named_pipe::ServerOptions;

    let name = format!(r"\\.\pipe\CloudSync!DesktopQueryV1!{}", std::process::id());
    // Retirement checks twice with the registry locked. Keep spare listeners
    // ready even while the dispatch thread is waiting on that same lock.
    for slot in 0..4 {
        let mut pipe = ServerOptions::new()
            .first_pipe_instance(slot == 0)
            .access_outbound(false)
            .reject_remote_clients(true)
            .create(&name)?;
        listeners.spawn(async move {
            while pipe.connect().await.is_ok() {
                let mut byte = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_secs(2), pipe.read(&mut byte)).await;
                if pipe.disconnect().is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}

/// Run the persistent multi-pipe IPC server on `pipe_name`.  `once=true` exits
/// after the first client disconnects (tests); the desktop uses the persistent
/// multi-client default.
pub fn run_server(pipe_name: &str, once: bool) -> Result<()> {
    #[cfg(windows)]
    {
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, async {
            validate_pipe_name(pipe_name)?;
            // If the role cannot be advertised, IPC still works but other
            // processes will conservatively reject concurrent retirement.
            let mut listeners = tokio::task::JoinSet::new();
            let _ = advertise_query_role(&mut listeners);
            let result = serve_pipe(pipe_name, once).await;
            listeners.shutdown().await;
            result
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, once);
        bail!("desktop IPC is only supported on Windows")
    }
}

/// Deterministic process-lifetime helper used by tests: wait until the named
/// pipe accepts a client or the deadline expires.
#[cfg(windows)]
pub fn wait_for_pipe(pipe_name: &str, timeout: Duration) -> Result<()> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let started = Instant::now();
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(_) => return Ok(()),
            Err(_) if started.elapsed() < timeout => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => bail!("IPC pipe {pipe_name} did not become ready: {e}"),
        }
    }
}

#[cfg(test)]
mod golden_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write_record(dir: &Path, record: &MountRecord) {
        status::write_record(dir, record).unwrap();
    }

    fn sample_record(mountpoint: &str, pid: u32) -> MountRecord {
        MountRecord {
            mountpoint: mountpoint.into(),
            remote: "local:C:\\CloudSync IPC 测试".into(),
            backend: "local".into(),
            state: "mounted".into(),
            pid,
            network_mode: true,
            drive_type: Some(4),
            volname: "CloudSync".into(),
            read_only: false,
            profile: "default".into(),
            cache_mode: "auto".into(),
            cache_dir: "C:\\cache dir".into(),
            cache_max_size: "10Gi".into(),
            cache_max_age: "1h".into(),
            read_ahead: "16Mi".into(),
            read_chunk_size: "4Mi".into(),
            dir_cache_time: "1m".into(),
            attr_timeout: "1s".into(),
            started_at: 1_700_000_000,
            error: Some("optional error text".into()),
            control_port: Some(48123),
            control_token: Some("control-token-value".into()),
            daemon_pid: Some(4242),
            effective: None,
            root: Some("C:\\root".into()),
            driver: Some("winfsp".into()),
        }
    }

    #[test]
    fn protocol_codec_roundtrip_and_validation() {
        let payload = encode_path_request("C:\\测试\\a.txt").unwrap();
        let frame = encode_request(OP_SHELL_LOOKUP, &payload).unwrap();
        assert_eq!(frame.len(), HEADER_LEN + payload.len());
        let (op, decoded) = decode_request(&frame).unwrap();
        assert_eq!(op, OP_SHELL_LOOKUP);
        assert_eq!(decoded, payload);

        let mut bad = frame.clone();
        bad[0] = b'X';
        assert!(decode_request(&bad).is_err());
        let mut bad = frame.clone();
        bad[4] = 2;
        assert!(decode_request(&bad).is_err());
        let mut bad = frame.clone();
        bad[8..12].copy_from_slice(&(MAX_REQUEST_PAYLOAD as u32 + 1).to_le_bytes());
        assert!(decode_request(&bad).is_err());
        assert!(decode_request(&frame[..HEADER_LEN - 1]).is_err());

        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(&RESPONSE_MAGIC);
        header[4] = 1;
        header[5] = STATUS_BAD_REQUEST;
        header[6] = OP_SHELL_LOOKUP;
        header[8..12].copy_from_slice(&7u32.to_le_bytes());
        let h = decode_response_header(&header).unwrap();
        assert_eq!((h.status, h.op, h.payload_len), (STATUS_BAD_REQUEST, OP_SHELL_LOOKUP, 7));
        header[0] = b'Z';
        assert!(decode_response_header(&header).is_err());

        // Unknown operations and malformed payloads are rejected without
        // touching the filesystem or registry.
        assert_eq!(dispatch(99, &[]).status, STATUS_UNKNOWN_OP);
        assert_eq!(dispatch(OP_MOUNT_STATUS, &[1]).status, STATUS_BAD_REQUEST);
        assert_eq!(dispatch(OP_SHELL_LOOKUP, &[]).status, STATUS_BAD_REQUEST);
        assert_eq!(dispatch(OP_STORAGE_USAGE, &[0xff, 0xff, 0xff, 0xff]).status, STATUS_BAD_REQUEST);
    }

    #[test]
    fn binary_vs_cli_semantic_parity() {
        let temp = tempfile::tempdir().unwrap();
        let mount_dir = temp.path().join("mounts");
        let local = temp.path().join("localappdata");
        std::fs::create_dir_all(&mount_dir).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        let old_mount = std::env::var_os("CLOUDSYNC_MOUNT_STATE_DIR");
        // Where Registry::user looks. It follows no links on Unix.
        let local = local.canonicalize().unwrap();
        let (registry_var, registry_base) = if cfg!(windows) { ("LOCALAPPDATA", local.clone()) }
            else if cfg!(target_os = "macos") { ("HOME", local.join("Library/Application Support")) }
            else { ("XDG_STATE_HOME", local.clone()) };
        let old_local = std::env::var_os(registry_var);
        std::env::set_var("CLOUDSYNC_MOUNT_STATE_DIR", &mount_dir);
        std::env::set_var(registry_var, &local);

        // --- mount_status: stale records exercise every optional field.
        write_record(&mount_dir, &sample_record("Z:", 0x7fff_fff0));
        let mut second = sample_record("Y:", 0x7fff_fff1);
        second.state = "error".into();
        second.error = None;
        second.control_port = None;
        second.control_token = None;
        second.daemon_pid = None;
        second.root = None;
        second.driver = None;
        second.drive_type = None;
        second.read_only = true;
        second.network_mode = false;
        write_record(&mount_dir, &second);

        let (cli_mounts, cli_stale) = status::live_status(&mount_dir);
        let cli_status = json!({"version": 1, "mounts": cli_mounts, "stale": cli_stale});
        let summary = mount_dir.join("state.json");
        std::fs::write(&summary, b"previous summary").unwrap();
        let response = dispatch(OP_MOUNT_STATUS, &[]);
        assert_eq!(std::fs::read(&summary).unwrap(), b"previous summary");
        assert_eq!(response.status, STATUS_OK, "mount_status dispatch failed");
        let (updated_at, bin_mounts, bin_stale) = decode_mount_status(&response.payload).unwrap();
        assert!(updated_at > 0);
        let bin_status = json!({"version": 1, "mounts": bin_mounts, "stale": bin_stale});
        assert_eq!(bin_status, cli_status, "binary mount_status differs from CLI JSON semantics");
        assert_eq!(bin_mounts.len(), 0);
        assert_eq!(bin_stale.len(), 2);
        let z = bin_stale.iter().find(|m| m.mountpoint == "Z:").unwrap();
        assert_eq!(z.control_token.as_deref(), Some("control-token-value"));
        assert_eq!(z.driver.as_deref(), Some("winfsp"));
        assert_eq!(z.daemon_pid, Some(4242));

        // --- storage_usage: all fields, including nullable numeric fields.
        let root = temp.path().join("workspace");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("payload.bin"), vec![7u8; 4096]).unwrap();
        let cli_report = capacity::report(Some(&root), None);
        assert_eq!(cli_report.state, "ok");
        assert_eq!(cli_report.workspace_bytes, Some(4096));
        let cli_value = serde_json::to_value(&cli_report).unwrap();
        let response = dispatch(OP_STORAGE_USAGE, &encode_path_request(&root.to_string_lossy()).unwrap());
        assert_eq!(response.status, STATUS_OK);
        let mut bin_report = decode_storage_usage(&response.payload).unwrap();
        assert_eq!(bin_report.total_bytes, cli_report.total_bytes);
        assert_eq!(bin_report.workspace_bytes, cli_report.workspace_bytes);
        assert_eq!(bin_report.detail, cli_report.detail);
        // free/used/percent are live volume counters: another process can
        // change a few bytes between the two probes on a busy host.  Assert
        // they are present and plausible, then compare every deterministic
        // field (the remaining fields are checked exactly below).
        assert!(bin_report.free_bytes.is_some() && bin_report.used_bytes.is_some() && bin_report.percent_used.is_some());
        assert!(bin_report.percent_used.unwrap() >= 0.0 && bin_report.percent_used.unwrap() <= 100.0);
        let (bin_free, bin_used) = (bin_report.free_bytes.unwrap(), bin_report.used_bytes.unwrap());
        let (cli_free, cli_used) = (cli_report.free_bytes.unwrap(), cli_report.used_bytes.unwrap());
        assert!(bin_free.abs_diff(cli_free) < 256 * 1024 * 1024, "volume free space moved unexpectedly far between probes");
        assert!(bin_used.abs_diff(cli_used) < 256 * 1024 * 1024, "volume used space moved unexpectedly far between probes");
        bin_report.free_bytes = cli_report.free_bytes;
        bin_report.used_bytes = cli_report.used_bytes;
        bin_report.percent_used = cli_report.percent_used;
        bin_report.collected_at = cli_report.collected_at;
        assert_eq!(serde_json::to_value(&bin_report).unwrap(), cli_value);

        // A missing root still reports the nearest existing ancestor's volume
        // quota (state=ok) while workspace_bytes stays unknown (None); this is
        // a successful IPC transport response with the same meaning as CLI.
        let missing = temp.path().join("does-not-exist");
        let response = dispatch(OP_STORAGE_USAGE, &encode_path_request(&missing.to_string_lossy()).unwrap());
        assert_eq!(response.status, STATUS_OK);
        let missing_report = decode_storage_usage(&response.payload).unwrap();
        assert_eq!(missing_report.state, "ok");
        assert_eq!(missing_report.workspace_bytes, None);
        let cli_missing = capacity::report(Some(&missing), None);
        assert_eq!(missing_report.state, cli_missing.state);
        assert_eq!(missing_report.workspace_bytes, cli_missing.workspace_bytes);

        // --- shell_lookup: build a real per-user registry entry.
        let ws_root = temp.path().join("ws root");
        let ws_state = temp.path().join("ws state");
        std::fs::create_dir_all(&ws_root).unwrap();
        std::fs::create_dir_all(&ws_state).unwrap();
        let file = ws_root.join("文档 1.txt");
        std::fs::write(&file, b"hello").unwrap();
        let registry_dir = registry_base.join("CloudSync").join("Workspaces");
        let mut private = std::fs::DirBuilder::new();
        private.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut private, 0o700);
        private.create(&registry_dir).unwrap();
        let id = |p: &Path| -> String { crate::model::file_key(p, &std::fs::symlink_metadata(p).unwrap()) };
        let root_canon = std::fs::canonicalize(&ws_root).unwrap();
        let state_canon = std::fs::canonicalize(&ws_state).unwrap();
        let record = json!({
            "profile": "smoke", "root": root_canon, "state": state_canon, "mode": "native",
            "cloud": false, "processor_family": "cloudsync",
            "root_id": id(&root_canon), "state_id": id(&state_canon)
        });
        std::fs::write(registry_dir.join("smoke.json"), serde_json::to_vec(&record).unwrap()).unwrap();
        let cli_selection = Registry::user().unwrap().select(&file).unwrap();
        let cli_value = serde_json::to_value(&cli_selection).unwrap();

        let response = dispatch(OP_SHELL_LOOKUP, &encode_path_request(&file.to_string_lossy()).unwrap());
        assert_eq!(response.status, STATUS_OK, "shell_lookup dispatch failed: {}", String::from_utf8_lossy(&response.payload));
        let wire = decode_shell_selection(&response.payload).unwrap();
        let bin_value = json!({
            "workspace": {
                "profile": wire.profile, "root": wire.root, "state": wire.state, "mode": wire.mode,
                "cloud": wire.cloud, "root_id": wire.root_id, "state_id": wire.state_id,
                "processor_family": wire.processor_family
            },
            "relative": wire.relative, "excluded": wire.excluded, "repository_path": wire.repository_path
        });
        assert_eq!(bin_value, cli_value, "binary shell_lookup differs from CLI JSON semantics");
        assert_eq!(wire.relative, "文档 1.txt");
        assert_eq!(wire.repository_path, "workspace/文档 1.txt");
        assert_eq!(wire.processor_family, crate::processor_family::ProcessorFamily::CloudSync);

        // Independent Restic registration and actual read-only selection; do not
        // infer the processor family from a display mode or a missing field.
        let restic_root = temp.path().join("restic root");
        let restic_state = temp.path().join("restic state");
        std::fs::create_dir_all(&restic_root).unwrap();
        std::fs::create_dir_all(&restic_state).unwrap();
        let restic_file = restic_root.join("report.txt");
        std::fs::write(&restic_file, b"owned fixture").unwrap();
        let restic_root = restic_root.canonicalize().unwrap();
        let restic_state = restic_state.canonicalize().unwrap();
        let db = rusqlite::Connection::open(restic_state.join("restic-workspace.db")).unwrap();
        db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)").unwrap();
        drop(db);
        let record = json!({
            "profile": "restic-smoke", "root": restic_root, "state": restic_state,
            "mode": "restic", "cloud": false, "processor_family": "restic",
            "root_id": id(&restic_root), "state_id": id(&restic_state)
        });
        std::fs::write(registry_dir.join("restic-smoke.json"), serde_json::to_vec(&record).unwrap()).unwrap();
        let restic_cli = Registry::user().unwrap().select(&restic_file).unwrap();
        let response = dispatch(OP_SHELL_LOOKUP, &encode_path_request(&restic_file.to_string_lossy()).unwrap());
        assert_eq!(response.status, STATUS_OK);
        let restic = decode_shell_selection(&response.payload).unwrap();
        assert_eq!(restic.processor_family, crate::processor_family::ProcessorFamily::Restic);
        assert_eq!(json!({"workspace": {
            "profile": restic.profile, "root": restic.root, "state": restic.state, "mode": restic.mode,
            "cloud": restic.cloud, "root_id": restic.root_id, "state_id": restic.state_id,
            "processor_family": restic.processor_family
        }, "relative": restic.relative, "excluded": restic.excluded, "repository_path": restic.repository_path}),
            serde_json::to_value(&restic_cli).unwrap());

        // A path outside every workspace is an operation error, mirrored by
        // the CLI's non-zero exit; the desktop falls back to the CLI path.
        let outside = temp.path().join("outside.txt");
        std::fs::write(&outside, b"x").unwrap();
        let response = dispatch(OP_SHELL_LOOKUP, &encode_path_request(&outside.to_string_lossy()).unwrap());
        assert_eq!(response.status, STATUS_ERROR);
        assert!(String::from_utf8_lossy(&response.payload).contains("configured CloudSync workspace"));

        match old_mount {
            Some(v) => std::env::set_var("CLOUDSYNC_MOUNT_STATE_DIR", v),
            None => std::env::remove_var("CLOUDSYNC_MOUNT_STATE_DIR"),
        }
        match old_local {
            Some(v) => std::env::set_var(registry_var, v),
            None => std::env::remove_var(registry_var),
        }
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn named_pipe_framing_reconnect_and_quit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe = format!(r"\\.\pipe\cloudsync-ipc-rust-test-{}", uuid::Uuid::new_v4());
        let server_pipe = pipe.clone();
        let server = tokio::spawn(async move { serve_pipe(&server_pipe, false).await });

        async fn connect(pipe: &str) -> tokio::net::windows::named_pipe::NamedPipeClient {
            let started = Instant::now();
            loop {
                match ClientOptions::new().open(pipe) {
                    Ok(c) => return c,
                    Err(_) if started.elapsed() < Duration::from_secs(5) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(e) => panic!("connect failed: {e}"),
                }
            }
        }
        async fn exchange(client: &mut tokio::net::windows::named_pipe::NamedPipeClient, op: u8, payload: &[u8]) -> Result<Response> {
            let frame = encode_request(op, payload)?;
            client.write_all(&frame).await?;
            client.flush().await?;
            let mut header = [0u8; HEADER_LEN];
            client.read_exact(&mut header).await?;
            let h = decode_response_header(&header)?;
            assert_eq!(h.op, op, "response op must echo the request op");
            let mut payload = vec![0u8; h.payload_len];
            if h.payload_len > 0 {
                client.read_exact(&mut payload).await?;
            }
            Ok(Response { status: h.status, payload })
        }

        // First connection: a binary mount_status response and an unknown op.
        let mut first = connect(&pipe).await;
        let response = exchange(&mut first, OP_MOUNT_STATUS, &[]).await.unwrap();
        assert_eq!(response.status, STATUS_OK);
        assert!(decode_mount_status(&response.payload).is_ok());
        let response = exchange(&mut first, 77, &[]).await.unwrap();
        assert_eq!(response.status, STATUS_UNKNOWN_OP);
        drop(first);

        // New connection to the same persistent server after the first drops.
        let mut second = connect(&pipe).await;
        let response = exchange(&mut second, OP_STORAGE_USAGE, &encode_path_request("C:\\definitely-missing-ipc-root").unwrap()).await.unwrap();
        assert_eq!(response.status, STATUS_OK);
        let missing_report = decode_storage_usage(&response.payload).unwrap();
        // A missing root falls back to the nearest existing ancestor for the
        // volume quota; workspace_bytes stays absent instead of fabricating 0.
        assert_eq!(missing_report.state, "ok");
        assert_eq!(missing_report.workspace_bytes, None);
        let response = exchange(&mut second, OP_QUIT, &[]).await.unwrap();
        assert_eq!(response.status, STATUS_OK);
        assert!(response.payload.is_empty());
        drop(second);
        tokio::time::timeout(Duration::from_secs(5), server).await.expect("server task timed out").unwrap().unwrap();
    }

    #[test]
    fn storage_usage_v2_and_cli_json_rpc_dispatch_parity() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("ws");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("sample.bin"), vec![3u8; 2048]).unwrap();

        // Compact 3-string form (local root)
        let req = encode_storage_usage_v2_request(&root.to_string_lossy(), "", "").unwrap();
        let resp = dispatch(OP_STORAGE_USAGE_V2, &req);
        assert_eq!(resp.status, STATUS_OK);
        let report: UsageReport = serde_json::from_slice(&resp.payload).unwrap();
        assert_eq!(report.state, "ok");
        assert_eq!(report.backend, "local");
        assert_eq!(report.source, "local-volume");
        assert_eq!(report.workspace_bytes, Some(2048));

        // Local storage config form
        let storage_root = temp.path().join("remote-local");
        std::fs::create_dir_all(&storage_root).unwrap();
        let storage_cfg = temp.path().join("local-storage.json");
        std::fs::write(
            &storage_cfg,
            serde_json::to_vec(&json!({
                "backend": "local",
                "processor_family":"cloudsync",
                "options": { "root": storage_root.to_string_lossy() }
            }))
            .unwrap(),
        )
        .unwrap();
        let req2 = encode_storage_usage_v2_request(
            &root.to_string_lossy(),
            &storage_cfg.to_string_lossy(),
            "",
        )
        .unwrap();
        let resp2 = dispatch(OP_STORAGE_USAGE_V2, &req2);
        assert_eq!(resp2.status, STATUS_OK);
        let report2: UsageReport = serde_json::from_slice(&resp2.payload).unwrap();
        assert_eq!(report2.state, "ok");
        assert_eq!(report2.backend, "local");
        assert_eq!(report2.workspace_bytes, Some(2048));

        // Empty targets rejected cleanly with STATUS_BAD_REQUEST
        let empty = encode_storage_usage_v2_request("", "", "").unwrap();
        assert_eq!(dispatch(OP_STORAGE_USAGE_V2, &empty).status, STATUS_BAD_REQUEST);

        // CLI JSON RPC allowlist: ping + local storage-test + rejection of unknown op
        let ping_resp = dispatch(OP_CLI_JSON_RPC, br#"{"op":"ping"}"#);
        assert_eq!(ping_resp.status, STATUS_OK);
        let ping_val: serde_json::Value = serde_json::from_slice(&ping_resp.payload).unwrap();
        assert_eq!(ping_val["ok"], true);
        assert_eq!(ping_val["protocol_version"], PROTOCOL_VERSION);

        let st_req = serde_json::to_vec(&json!({
            "op": "storage-test",
            "params": { "storage": storage_cfg.to_string_lossy(), "write": true }
        }))
        .unwrap();
        let st_resp = dispatch(OP_CLI_JSON_RPC, &st_req);
        assert_eq!(st_resp.status, STATUS_OK, "storage-test failed: {}", String::from_utf8_lossy(&st_resp.payload));
        let st_val: serde_json::Value = serde_json::from_slice(&st_resp.payload).unwrap();
        assert_eq!(st_val["ok"], true);
        assert_eq!(st_val["backend"], "local");

        assert_eq!(
            dispatch(OP_CLI_JSON_RPC, br#"{"op":"arbitrary-shell-exec"}"#).status,
            STATUS_BAD_REQUEST
        );
    }

    #[cfg(windows)]
    #[test]
    fn processor_policy_explicit_browse_envelope_rejects_mutation_stale_and_mixed_requests(){
        let subject="ab".repeat(32);
        let valid=json!({
            "action":"history-list-versions","root":"C:/isolated/root","state":"C:/isolated/state",
            "storage":"C:/isolated/config.json","expected_control_generation":3,"expected_revision":4,
            "expected_split_revision":5,"history_page_limit":32,
            "browse_observe":{"workspace_generation":1,"snapshot_epoch":10,"refresh":true,"history_metadata_binding":subject}
        });
        let parse=|body:&serde_json::Value|serde_json::from_value::<ProcessorPolicyRequest>(body.clone()).unwrap();
        let req=parse(&valid);
        let parsed=owner_browse_request(&req,&req.action).unwrap();
        assert_eq!(parsed.workspace_generation,1);
        assert_eq!(parsed.snapshot_epoch,10);
        assert!(matches!(&parsed.command,crate::owner_control_ipc::BrowseObserveCommand::HistoryListVersions{refresh:true,..}));
        let flags=req.browse_observe.as_ref().unwrap();
        let mut snapshot=json!({"expected_control_generation":3,"expected_revision":4,"expected_split_revision":5,
            "snapshot_epoch":10,"ordinary_history_metadata_binding":subject,"ordinary_history_metadata_origin":"cloudsync_owned_archive",
            "ordinary_history_metadata_supported":true,"ordinary_history_metadata_readonly":true});
        bind_owner_browse_snapshot(&mut snapshot,&parsed,flags).unwrap();
        assert_eq!(snapshot["browse_workspace_generation"],1);
        snapshot["snapshot_epoch"]=json!(9);assert!(bind_owner_browse_snapshot(&mut snapshot,&parsed,flags).is_err());
        snapshot["snapshot_epoch"]=json!(10);snapshot["ordinary_history_metadata_binding"]=json!("cd".repeat(32));
        assert!(bind_owner_browse_snapshot(&mut snapshot,&parsed,flags).is_err());
        for (key,value) in [
            ("action",json!("history-purge")),("confirm_irreversible",json!(true)),
            ("history_refresh",json!(false)),("history_cursor",json!(format!("32:{}",subject))),
            ("recycle_origin",json!("managed")),
        ]{
            let mut malformed=valid.clone();malformed[key]=value;
            let req=parse(&malformed);assert!(owner_browse_request(&req,&req.action).is_err(),"{key}");
            assert_eq!(dispatch(OP_PROCESSOR_POLICY,&serde_json::to_vec(&malformed).unwrap()).status,STATUS_BAD_REQUEST);
        }
        let mut malformed=valid.clone();malformed["browse_observe"]["workspace_generation"]=json!(0);
        let req=parse(&malformed);assert!(owner_browse_request(&req,&req.action).is_err());
        let recycle=json!({"action":"recycle-list","root":"C:/isolated/root","state":"C:/isolated/state",
            "expected_control_generation":3,"expected_revision":4,"expected_split_revision":5,
            "recycle_origin":"managed","recycle_page_limit":32,
            "browse_observe":{"workspace_generation":1,"snapshot_epoch":11,"refresh":false,
                "recycle_metadata_binding":"cd".repeat(32),"recycle_origin_label":"managed"}});
        let req=parse(&recycle);
        let parsed=owner_browse_request(&req,&req.action).unwrap();
        assert!(matches!(&parsed.command,crate::owner_control_ipc::BrowseObserveCommand::RecycleList{..}));
        let mut recycle_snapshot=json!({"expected_control_generation":3,"expected_revision":4,"expected_split_revision":5,
            "snapshot_epoch":11,"recycle_browse_binding":"cd".repeat(32),"recycle_browse_origin":"managed","recycle_browse_readonly":true});
        bind_owner_browse_snapshot(&mut recycle_snapshot,&parsed,req.browse_observe.as_ref().unwrap()).unwrap();
        recycle_snapshot["recycle_browse_origin"]=json!("native");
        assert!(bind_owner_browse_snapshot(&mut recycle_snapshot,&parsed,req.browse_observe.as_ref().unwrap()).is_err());
        let mut mismatch=recycle.clone();mismatch["browse_observe"]["recycle_origin_label"]=json!("native");
        let req=parse(&mismatch);assert!(owner_browse_request(&req,&req.action).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn processor_policy_ipc_roundtrip_on_internal_index_workspace() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("ordinary-ws");
        let state = root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        std::fs::create_dir_all(root.join("Docs")).unwrap();
        std::fs::write(root.join("Docs").join("note.txt"), b"hello").unwrap();

        let call_policy = |req: serde_json::Value| -> (u8, serde_json::Value) {
            let bytes = serde_json::to_vec(&req).unwrap();
            let resp = dispatch(OP_PROCESSOR_POLICY, &bytes);
            let parsed = if resp.status == STATUS_OK {
                serde_json::from_slice(&resp.payload).unwrap()
            } else {
                json!({"error": String::from_utf8_lossy(&resp.payload)})
            };
            (resp.status, parsed)
        };

        // 1. get (before any save, with internal index state dir not yet created)
        let (st, snap0) = call_policy(json!({
            "action": "get",
            "root": root.to_string_lossy(),
            "state": state.to_string_lossy(),
            "target": "Docs"
        }));
        assert_eq!(st, STATUS_OK, "get failed: {snap0}");
        assert_eq!(snap0["policy_revision"], 0);
        assert_eq!(snap0["split_revision"], 0);
        assert_eq!(snap0["default"]["compression"], "off");

        assert_eq!(snap0["format_editable"], false);
        assert_eq!(snap0["format_limit_reason"], "configuration-only");
        let mut set_default = json!({
            "action":"set-default","root":root,"state":state,
            "expected_revision":0,"expected_split_revision":0,
            "compression":"gzip","compression_level":7,"content_crypt":"off",
            "pack":"off","self_preview":"off","split_mode":"off"
        });
        assert_eq!(call_policy(set_default.clone()).0, STATUS_ERROR);
        assert!(!state.exists(), "an unsupported backend must not create a draft");

        let storage = temp.path().join("storage.json");
        let original = br#"{"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{}}"#;
        std::fs::write(&storage, original).unwrap();
        set_default["storage"] = json!(storage);
        for (field, value) in [("pack","on"), ("self_preview","on"), ("split_mode","rclone_simple_json"), ("content_crypt","on")] {
            let mut unsupported = set_default.clone();
            unsupported[field] = json!(value);
            unsupported["wps_key_ready"] = json!(true); // a hint cannot create a missing credential
            assert_eq!(call_policy(unsupported).0, STATUS_ERROR);
        }
        for (mode, level) in [("gzip", 10), ("zstd", 23)] {
            let mut invalid = set_default.clone();
            invalid["compression"] = json!(mode);
            invalid["compression_level"] = json!(level);
            assert_eq!(call_policy(invalid).0, STATUS_ERROR);
        }
        assert_eq!(std::fs::read(&storage).unwrap().as_slice(), original);
        let (st, held) = call_policy(set_default);
        assert_eq!(st, STATUS_ERROR, "ownerless set-default must HOLD");
        assert!(held["error"].as_str().unwrap().contains("verified workspace writer"));
        assert!(!state.exists(), "ownerless edit must not initialize workspace state");
        for action in ["set-rule","remove-rule"] {
            let (st, held)=call_policy(json!({
                "action":action,"root":root,"state":state,"storage":storage,
                "expected_revision":0,"expected_split_revision":0,
                "kind":"directory","path":"Docs","target":"Docs",
                "compression":"zstd","compression_level":22,
                "content_crypt":"inherit","self_preview":"inherit","split_mode":"inherit"
            }));
            assert_eq!(st,STATUS_ERROR);
            assert!(held["error"].as_str().unwrap().contains("verified workspace writer"));
        }
        assert_eq!(std::fs::read(&storage).unwrap().as_slice(),original);
        assert!(!state.exists());
        assert_eq!(std::fs::read(root.join("Docs").join("note.txt")).unwrap(),b"hello");
        let (st, unchanged)=call_policy(json!({"action":"get","root":root,"state":state,"storage":storage,"target":"Docs"}));
        assert_eq!(st,STATUS_OK,"read-only inspection remains available: {unchanged}");
        assert_eq!(unchanged["policy_revision"],0);
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multi_pipe_concurrent_slow_channel_does_not_block_fast_channel() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe = format!(r"\\.\pipe\cloudsync-ipc-multipipe-test-{}", uuid::Uuid::new_v4());
        let server_pipe = pipe.clone();
        let server = tokio::spawn(async move { serve_pipe(&server_pipe, false).await });

        // Local mock CloudSync Server that intentionally holds /v1/storage/usage for 450ms.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let http_task = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 8192 {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(
                req_text.to_ascii_lowercase().contains("authorization: bearer transient-test-token"),
                "unexpected request headers: {req_text}"
            );
            std::thread::sleep(Duration::from_millis(450));
            let body = serde_json::to_string(&json!({
                "version": 1,
                "state": "ok",
                "backend": "cloudsync-server",
                "source": "remote-volume",
                "total_bytes": 1000000,
                "used_bytes": 250000,
                "free_bytes": 750000,
                "percent_used": 25.0,
                "workspace_bytes": 1024,
                "detail": "mock slow server",
                "error": null,
                "collected_at": 1700000000
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });

        async fn connect(pipe: &str) -> tokio::net::windows::named_pipe::NamedPipeClient {
            let started = Instant::now();
            loop {
                match ClientOptions::new().open(pipe) {
                    Ok(c) => return c,
                    Err(_) if started.elapsed() < Duration::from_secs(5) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(e) => panic!("connect failed: {e}"),
                }
            }
        }
        async fn exchange(client: &mut tokio::net::windows::named_pipe::NamedPipeClient, op: u8, payload: &[u8]) -> Result<Response> {
            let frame = encode_request(op, payload)?;
            client.write_all(&frame).await?;
            client.flush().await?;
            let mut header = [0u8; HEADER_LEN];
            client.read_exact(&mut header).await?;
            let h = decode_response_header(&header)?;
            assert_eq!(h.op, op);
            let mut payload = vec![0u8; h.payload_len];
            if h.payload_len > 0 {
                client.read_exact(&mut payload).await?;
            }
            Ok(Response { status: h.status, payload })
        }

        let mut chan_a = connect(&pipe).await;
        let mut chan_b = connect(&pipe).await;

        let slow_payload = encode_storage_usage_v2_extended_request(
            STORAGE_USAGE_KIND_SERVER_API,
            "",
            "",
            "",
            &format!("http://{addr}"),
            "",
            "transient-test-token",
        )
        .unwrap();

        // Start slow network quota RPC on Channel B.
        let slow_fut = tokio::spawn(async move {
            let r = exchange(&mut chan_b, OP_STORAGE_USAGE_V2, &slow_payload).await.unwrap();
            (chan_b, r)
        });

        // Give Channel B 60ms to enter the blocking HTTP wait, then fire 8 fast
        // OP_MOUNT_STATUS requests on Channel A and verify they finish well before
        // Channel B's 450ms HTTP sleep completes!
        tokio::time::sleep(Duration::from_millis(60)).await;
        let fast_started = Instant::now();
        for _ in 0..8 {
            let resp = exchange(&mut chan_a, OP_MOUNT_STATUS, &[]).await.unwrap();
            assert_eq!(resp.status, STATUS_OK);
            assert!(decode_mount_status(&resp.payload).is_ok());
        }
        let fast_elapsed = fast_started.elapsed();
        assert!(
            fast_elapsed < Duration::from_millis(250),
            "Channel A was blocked by slow Channel B (elapsed={fast_elapsed:?})"
        );

        let (chan_b, slow_resp) = slow_fut.await.unwrap();
        assert_eq!(slow_resp.status, STATUS_OK);
        let report: UsageReport = serde_json::from_slice(&slow_resp.payload).unwrap();
        assert_eq!(report.state, "ok");
        assert_eq!(report.backend, "cloudsync-server");
        assert_eq!(report.total_bytes, Some(1_000_000));
        assert_eq!(report.used_bytes, Some(250_000));

        // Clean shutdown while chan_b is still open (tests shutdown_notify wakes idle sibling!).
        let quit_resp = exchange(&mut chan_a, OP_QUIT, &[]).await.unwrap();
        assert_eq!(quit_resp.status, STATUS_OK);
        drop(chan_a);
        drop(chan_b);
        http_task.join().unwrap();
        tokio::time::timeout(Duration::from_secs(5), server).await.expect("server task timed out").unwrap().unwrap();
    }
}
