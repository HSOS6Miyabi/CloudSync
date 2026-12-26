//! Persistent Windows named-pipe IPC for the desktop's hot read-only calls.
//!
//! The desktop previously spawned `cloudsync.exe` (~35-45 ms) for every
//! `mount-status --json`, `shell-lookup --path ...` and local
//! `storage-usage --root ... --json`.  This module keeps one read-only
//! `ipc-server` process alive for the lifetime of the desktop and serves those
//! calls over a per-launch named pipe.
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
//! Status `0` means the payload is a binary structured response; any other
//! status carries a UTF-8 error message.  The CLI's JSON output is NOT used
//! on this channel; CLI commands keep their existing JSON contract
//! unchanged.  `tests` below verify semantic parity between the two.
//!
//! Operations:
//!   * `1 mount_status`: empty request -> updated_at, live mounts, stale mounts.
//!   * `2 shell_lookup`: path -> workspace selection.
//!   * `3 storage_usage`: local root path -> capacity report (no `--storage`,
//!     so no storage credentials are ever needed by the server).
//!   * `4 quit`: empty -> empty, then the server exits.
//!
//! Security: the desktop generates a fresh random pipe name per launch and
//! the server uses the default same-user DACL plus `first_pipe_instance`.
//! The server only exposes the read-only operations above and is launched
//! with token/password environment variables removed by the desktop.

use anyhow::{bail, ensure, Context, Result};
use std::path::Path;
use std::time::{Duration, Instant};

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

pub const OP_MOUNT_STATUS: u8 = 1;
pub const OP_SHELL_LOOKUP: u8 = 2;
pub const OP_STORAGE_USAGE: u8 = 3;
pub const OP_QUIT: u8 = 4;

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct RequestHeader {
    op: u8,
    payload_len: usize,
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

fn decode_request_header(header: &[u8]) -> Result<RequestHeader> {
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

fn encode_response_frame(op: u8, response: &Response) -> Result<Vec<u8>> {
    ensure!(response.payload.len() <= MAX_RESPONSE_PAYLOAD, "IPC response payload is too large");
    let mut out = Vec::with_capacity(HEADER_LEN + response.payload.len());
    out.extend_from_slice(&RESPONSE_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(response.status);
    out.push(op);
    out.push(0);
    out.extend_from_slice(&(response.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&response.payload);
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
/// `u8 excluded`, `repository_path`.
pub fn encode_shell_selection(selection: &crate::workspaces::Selection) -> Result<Vec<u8>> {
    let w = &selection.workspace;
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
    d.finish()?;
    Ok(ShellSelectionWire { profile, root, state, mode, cloud, root_id, state_id, relative, excluded, repository_path })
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

/// Execute one read-only operation.  This is synchronous and is also called
/// directly by parity tests (no pipe involved).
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
                // Local-volume report only.  No storage config or secrets are
                // read by this operation; the desktop keeps `--storage` calls
                // on the existing CLI fallback path.
                let report = capacity::report(Some(Path::new(&root)), None);
                match encode_storage_usage(&report) {
                    Ok(p) => ok(p),
                    Err(e) => error(STATUS_ERROR, format!("{e:#}")),
                }
            }
        },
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
async fn serve_pipe(pipe_name: &str, once: bool) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;

    validate_pipe_name(pipe_name)?;
    // first_pipe_instance(true): fail instead of attaching to a pre-existing
    // pipe with the same random name.
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(pipe_name)
        .with_context(|| format!("create named pipe {pipe_name}"))?;
    loop {
        server.connect().await.context("accept IPC client")?;
        // Create the next instance before serving the current client so a
        // reconnect after a dropped connection can be accepted immediately.
        let next = ServerOptions::new().create(pipe_name).context("create next named pipe instance")?;
        let mut conn = server;
        server = next;
        let quit = serve_connection(&mut conn, once).await.unwrap_or(false);
        if quit || once {
            break;
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn serve_connection(
    conn: &mut tokio::net::windows::named_pipe::NamedPipeServer,
    once: bool,
) -> Result<bool> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let mut header = [0u8; HEADER_LEN];
        if let Err(e) = conn.read_exact(&mut header).await {
            return match e.kind() {
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset => Ok(false),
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
        let mut payload = vec![0u8; header.payload_len];
        if header.payload_len > 0 {
            conn.read_exact(&mut payload).await.context("read IPC request payload")?;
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
            let frame = encode_response_frame(header.op, &ok(Vec::new()))?;
            conn.write_all(&frame).await.context("write IPC quit response")?;
            let _ = conn.flush().await;
            return Ok(true);
        }
        let response = dispatch(header.op, &payload);
        let frame = encode_response_frame(header.op, &response)?;
        conn.write_all(&frame).await.context("write IPC response")?;
        conn.flush().await.context("flush IPC response")?;
        let _ = once;
    }
}

// The '!' delimiter cannot occur in a caller-supplied IPC name (including
// legacy servers). This separate, local-only endpoint proves a process role
// for the retirement census. It never carries requests, paths or credentials.
#[cfg(windows)]
fn advertise_query_role() -> std::io::Result<()> {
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
        tokio::spawn(async move {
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

/// Run the read-only IPC server on `pipe_name`.  `once=true` exits after the
/// first client disconnects (tests); the desktop uses the persistent default.
pub fn run_server(pipe_name: &str, once: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("create IPC server runtime")?;
        rt.block_on(async {
            validate_pipe_name(pipe_name)?;
            // If the role cannot be advertised, IPC still works but other
            // processes will conservatively reject concurrent retirement.
            let _ = advertise_query_role();
            serve_pipe(pipe_name, once).await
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
        let old_local = std::env::var_os("LOCALAPPDATA");
        std::env::set_var("CLOUDSYNC_MOUNT_STATE_DIR", &mount_dir);
        std::env::set_var("LOCALAPPDATA", &local);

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
        let registry_dir = local.join("CloudSync").join("Workspaces");
        std::fs::create_dir_all(&registry_dir).unwrap();
        let id = |p: &Path| -> String { crate::model::file_key(p, &std::fs::symlink_metadata(p).unwrap()) };
        let root_canon = std::fs::canonicalize(&ws_root).unwrap();
        let state_canon = std::fs::canonicalize(&ws_state).unwrap();
        let record = json!({
            "profile": "smoke", "root": root_canon, "state": state_canon, "mode": "native",
            "cloud": false, "root_id": id(&root_canon), "state_id": id(&state_canon)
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
                "cloud": wire.cloud, "root_id": wire.root_id, "state_id": wire.state_id
            },
            "relative": wire.relative, "excluded": wire.excluded, "repository_path": wire.repository_path
        });
        assert_eq!(bin_value, cli_value, "binary shell_lookup differs from CLI JSON semantics");
        assert_eq!(wire.relative, "文档 1.txt");
        assert_eq!(wire.repository_path, "workspace/文档 1.txt");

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
            Some(v) => std::env::set_var("LOCALAPPDATA", v),
            None => std::env::remove_var("LOCALAPPDATA"),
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
}
