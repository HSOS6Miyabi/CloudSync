//! Single source of truth for Sync-Daemon -> Desktop structured events.
//!
//! Supports two distinct modes (zero silent fallback when pipe IPC is configured):
//! 1. **Binary Named Event Pipe (`CSAE` v1)** — atomic 12-byte length-prefixed
//!    frames written over a Windows named pipe (`\\.\pipe\cloudsync-events-*`),
//!    completely decoupled from diagnostic `stderr` logs. When
//!    `CLOUDSYNC_EVENT_PIPE` is set, connection or write failures fail closed:
//!    the error is logged to `stderr`, the sink transitions to `Failed`, and
//!    protocol events are NEVER downgraded to `stdout`.
//! 2. **Standalone CLI stdout output** — used only when `CLOUDSYNC_EVENT_PIPE`
//!    is unset/absent, emitting exact human-readable single-line output
//!    (`SYNC START`, `SYNC OK`, `SYNC PAUSED`, `SYNC RESUMED`, `SYNC STATUS {...}`,
//!    `SYNC ERROR ...`, `SYNC SUMMARY {...}`, `ACTIVITY {...}`, `TRANSFER {...}`,
//!    `DETACH START/OK/ERROR`, `STARTUP ERROR {...}`) serialized under a single
//!    stdout mutex so concurrent threads never interleave partial lines.
//!
//! Binary `CSAE` v1 frame layout (all integers little-endian):
//! - Bytes `0..4`:  magic `*b"CSAE"`
//! - Byte  `4`:     version `1u8`
//! - Byte  `5`:     kind `u8` (`1=SyncLifecycle`, `2=SyncError`, `3=SyncSummary`,
//!                  `4=Activity`, `5=Transfer`, `6=ProviderNotice`)
//! - Bytes `6..8`:  flags `u16` (`0`)
//! - Bytes `8..12`: payload length `u32` (max `4 MiB`)
//! - Bytes `12..`:  UTF-8 JSON object payload

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    io::Write,
    sync::{Mutex, Once, OnceLock},
};

/// 4-byte binary frame magic matching `windows/binary_event_pipe.h`.
pub const EVENT_MAGIC: [u8; 4] = *b"CSAE";
/// Protocol version for `CSAE` frames.
pub const EVENT_VERSION: u8 = 1;
/// Fixed header size in bytes (`magic[4] + version[1] + kind[1] + flags[2] + length[4]`).
pub const EVENT_HEADER_LEN: usize = 12;
/// Maximum allowed JSON payload size per frame (4 MiB).
pub const MAX_EVENT_PAYLOAD: usize = 4 * 1024 * 1024;
/// Environment variable checked automatically for desktop named event pipe handoff.
pub const EVENT_PIPE_ENV: &str = "CLOUDSYNC_EVENT_PIPE";

/// Wire event category encoded in byte 5 of the `CSAE` v1 header.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    SyncLifecycle = 1,
    SyncError = 2,
    SyncSummary = 3,
    Activity = 4,
    Transfer = 5,
    ProviderNotice = 6,
}

impl EventKind {
    /// Decode a wire `kind` byte into a typed `EventKind`.
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SyncLifecycle),
            2 => Some(Self::SyncError),
            3 => Some(Self::SyncSummary),
            4 => Some(Self::Activity),
            5 => Some(Self::Transfer),
            6 => Some(Self::ProviderNotice),
            _ => None,
        }
    }
}

/// Decoded 12-byte `CSAE` v1 frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventHeader {
    pub kind: EventKind,
    pub flags: u16,
    pub length: usize,
}

/// Item type reported in structured `ACTIVITY` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    File,
    Dir,
}

/// Encode a `CSAE` v1 binary frame (12-byte header + UTF-8 JSON payload).
pub fn encode_frame(kind: EventKind, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= MAX_EVENT_PAYLOAD,
        "CSAE event payload exceeds 4 MiB limit"
    );
    let mut frame = Vec::with_capacity(EVENT_HEADER_LEN + payload.len());
    frame.extend_from_slice(&EVENT_MAGIC);
    frame.push(EVENT_VERSION);
    frame.push(kind as u8);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Validate and decode a 12-byte `CSAE` v1 header.
pub fn decode_header(header: &[u8]) -> Result<EventHeader> {
    ensure!(
        header.len() == EVENT_HEADER_LEN,
        "CSAE event header is truncated"
    );
    ensure!(&header[0..4] == &EVENT_MAGIC, "CSAE event magic is invalid");
    ensure!(
        header[4] == EVENT_VERSION,
        "unsupported CSAE event protocol version: {}",
        header[4]
    );
    let kind = EventKind::from_u8(header[5])
        .with_context(|| format!("unknown CSAE event kind: {}", header[5]))?;
    let flags = u16::from_le_bytes([header[6], header[7]]);
    let length = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    ensure!(
        length <= MAX_EVENT_PAYLOAD,
        "CSAE event payload length exceeds 4 MiB limit"
    );
    Ok(EventHeader {
        kind,
        flags,
        length,
    })
}

/// Decode a complete `CSAE` v1 frame into `(EventKind, payload_bytes)`.
pub fn decode_frame(frame: &[u8]) -> Result<(EventKind, Vec<u8>)> {
    ensure!(
        frame.len() >= EVENT_HEADER_LEN,
        "CSAE event frame is truncated"
    );
    let header = decode_header(&frame[..EVENT_HEADER_LEN])?;
    ensure!(
        frame.len() == EVENT_HEADER_LEN + header.length,
        "CSAE event frame length mismatch"
    );
    let payload = &frame[EVENT_HEADER_LEN..];
    std::str::from_utf8(payload).context("CSAE event payload is not valid UTF-8")?;
    Ok((header.kind, payload.to_vec()))
}

/// Validate a Windows named event pipe path (`\\.\pipe\...`).
pub fn validate_event_pipe_name(pipe_path: &str) -> Result<()> {
    const PREFIX: &str = r"\\.\pipe\";
    ensure!(
        pipe_path.starts_with(PREFIX),
        "event pipe path must start with \\\\.\\pipe\\"
    );
    let suffix = &pipe_path[PREFIX.len()..];
    ensure!(
        !suffix.is_empty() && suffix.len() <= 200,
        "event pipe name suffix has an invalid length"
    );
    ensure!(
        !suffix.contains(".."),
        "event pipe name suffix must not contain parent traversal"
    );
    ensure!(
        suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "event pipe name suffix contains invalid characters"
    );
    Ok(())
}

fn sanitize_single_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch == '\r' || ch == '\n' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim_end().to_owned()
}

/// The desktop owns one write-only IOCP pipe. Only its writer task touches the
/// connection. Control and terminal frames wait only after releasing the
/// mode mutex. Intermediate samples never suspend under an attempt's lock.
#[cfg(windows)]
struct DesktopPipe {
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, tokio::sync::oneshot::Sender<()>)>,
    failure: std::sync::Arc<OnceLock<String>>,
}

#[cfg(windows)]
fn open_event_pipe(pipe_path: &str) -> Result<DesktopPipe> {
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
    use tokio::{io::AsyncWriteExt, net::windows::named_pipe::ClientOptions};
    validate_event_pipe_name(pipe_path)?;
    let runtime = cloudsync_transfer_io::runtime()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut client = loop {
        let result = {
            let _entered = runtime.enter();
            ClientOptions::new().read(false).write(true).open(pipe_path)
        };
        match result {
            Ok(pipe) => break pipe,
            Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline
                && (cloudsync_transfer_io::in_task() || tokio::runtime::Handle::try_current().is_err()) => {
                cloudsync_transfer_io::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(e).context("connect to desktop event pipe"),
        }
    };
    ensure!(unsafe { GetFileType(client.as_raw_handle()) } == FILE_TYPE_PIPE, "invalid event pipe");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Vec<u8>,tokio::sync::oneshot::Sender<()>)>(128);
    let failure = std::sync::Arc::new(OnceLock::new());
    let failed = failure.clone();
    runtime.spawn(async move {
        while let Some((frame, ack)) = rx.recv().await {
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                client.write_all(&frame).await?;
                client.flush().await
            }).await;
            let reason = match result {
                Ok(Ok(())) => { let _ = ack.send(()); continue; },
                Ok(Err(e)) => format!("write desktop event frame: {e}"),
                Err(_) => "desktop event pipe stalled".to_string(),
            };
            eprintln!("Binary event pipe IPC failed ({reason}); stdout fallback forbidden");
            let _ = failed.set(reason);
            break;
        }
    });
    Ok(DesktopPipe { tx, failure })
}

enum SinkMode {
    Stdout,
    BinaryPipe(Box<dyn Write + Send>),
    #[cfg(windows)]
    Desktop(DesktopPipe),
    /// Fail-closed terminal state entered when `CLOUDSYNC_EVENT_PIPE` fails to
    /// connect or disconnects mid-run. Subsequent protocol writes are dropped
    /// instead of ever falling back to `stdout`.
    Failed(String),
    #[cfg(test)]
    TextBuffer(Box<dyn Write + Send>),
}

/// Thread-safe event sink supporting binary `CSAE` v1 pipe framing (fail-closed)
/// and standalone CLI single-line stdout output.
pub struct EventSink {
    mode: Mutex<SinkMode>,
    stdout_lock: Mutex<()>,
}

impl EventSink {
    /// Create a sink targeting standard output (standalone CLI mode only).
    pub fn stdout() -> Self {
        Self {
            mode: Mutex::new(SinkMode::Stdout),
            stdout_lock: Mutex::new(()),
        }
    }

    /// Create a sink writing `CSAE` v1 binary frames to an arbitrary writer.
    pub fn binary_writer<W: Write + Send + 'static>(writer: W) -> Self {
        Self {
            mode: Mutex::new(SinkMode::BinaryPipe(Box::new(writer))),
            stdout_lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    fn text_writer<W: Write + Send + 'static>(writer: W) -> Self {
        Self {
            mode: Mutex::new(SinkMode::TextBuffer(Box::new(writer))),
            stdout_lock: Mutex::new(()),
        }
    }

    #[cfg(windows)]
    fn set_desktop_pipe(&self, pipe: DesktopPipe) {
        let mut guard = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        *guard = SinkMode::Desktop(pipe);
    }

    fn mode(&self) -> std::sync::MutexGuard<'_, SinkMode> {
        let guard = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(windows)]
        let guard = {
            let mut guard = guard;
            if let SinkMode::Desktop(pipe) = &*guard {
                if let Some(reason) = pipe.failure.get() {
                    *guard = SinkMode::Failed(reason.clone());
                }
            }
            guard
        };
        guard
    }

    fn set_failed(&self, reason: String) {
        let mut guard = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        *guard = SinkMode::Failed(reason);
    }

    /// Return `true` when connected to a binary `CSAE` v1 event pipe sink.
    pub fn is_binary_connected(&self) -> bool {
        let guard = self.mode();
        #[cfg(windows)]
        if matches!(*guard, SinkMode::Desktop(_)) { return true; }
        matches!(*guard, SinkMode::BinaryPipe(_))
    }

    /// Return `true` when binary pipe IPC failed or disconnected (fail-closed).
    pub fn is_failed(&self) -> bool {
        matches!(*self.mode(), SinkMode::Failed(_))
    }

    /// Return the last binary pipe IPC failure reason, if in `Failed` state.
    pub fn failure_reason(&self) -> Option<String> {
        let guard = self.mode();
        match &*guard {
            SinkMode::Failed(reason) => Some(reason.clone()),
            _ => None,
        }
    }

    fn emit(&self, kind: EventKind, binary_payload: &Value, text_lines: &[String]) {
        let mut guard = self.mode();
        match &mut *guard {
            #[cfg(windows)]
            SinkMode::Desktop(pipe) => {
                // Progress callbacks can run inside the attempt's ordering fence.
                // Never yield with that fence held, including while the UI is busy.
                // Leave 32 of the 128 slots available to starts, results and controls.
                let sample = kind == EventKind::Transfer
                    && binary_payload.get("phase").and_then(Value::as_str) == Some("progress");
                if sample && !pipe.tx.is_closed() && pipe.tx.capacity() <= 32 {
                    return;
                }
                let (ack, done) = tokio::sync::oneshot::channel();
                let queued = serde_json::to_vec(binary_payload)
                    .context("serialize CSAE event payload")
                    .and_then(|bytes| encode_frame(kind, &bytes))
                    .and_then(|frame| pipe.tx.try_send((frame, ack))
                        .map_err(|_| anyhow::anyhow!("desktop event queue unavailable")));
                if let Err(error) = queued {
                    eprintln!("Binary event pipe IPC failed ({error}); stdout fallback forbidden");
                    *guard = SinkMode::Failed(error.to_string());
                    return;
                }
                drop(guard);
                // A native callback or async producer need not re-enter its
                // reactor. A synchronous or stackful visitor can await delivery.
                if !sample && (cloudsync_transfer_io::in_task() || tokio::runtime::Handle::try_current().is_err()) {
                    let _ = cloudsync_transfer_io::wait(done);
                }
            }
            SinkMode::BinaryPipe(writer) => {
                let write_result = serde_json::to_vec(binary_payload)
                    .context("serialize CSAE event payload")
                    .and_then(|json_bytes| encode_frame(kind, &json_bytes))
                    .and_then(|frame| {
                        writer
                            .write_all(&frame)
                            .and_then(|()| writer.flush())
                            .context("write CSAE event frame to binary pipe")
                    });
                if let Err(err) = write_result {
                    // Fail closed: NEVER silently downgrade to stdout on pipe write
                    // failure or disconnect. Log to stderr and drop future events.
                    let reason = format!("{err:#}");
                    eprintln!(
                        "Binary event pipe IPC failed ({reason}); dropping protocol event (stdout fallback forbidden)"
                    );
                    *guard = SinkMode::Failed(reason);
                }
            }
            SinkMode::Failed(_) => {
                // Fail closed: stdout fallback is strictly forbidden once binary
                // pipe IPC failed to connect or disconnected mid-run.
            }
            SinkMode::Stdout => {
                drop(guard);
                self.write_stdout_lines(text_lines);
            }
            #[cfg(test)]
            SinkMode::TextBuffer(writer) => {
                let mut block = String::new();
                for line in text_lines {
                    block.push_str(line);
                    block.push('\n');
                }
                let _ = writer.write_all(block.as_bytes());
                let _ = writer.flush();
            }
        }
    }

    fn write_stdout_lines(&self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let mut block = String::new();
        for line in lines {
            block.push_str(line);
            block.push('\n');
        }
        let _order = self.stdout_lock.lock().unwrap_or_else(|e| e.into_inner());
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(block.as_bytes());
        let _ = handle.flush();
    }

    pub fn emit_sync_start(&self) {
        self.emit(
            EventKind::SyncLifecycle,
            &json!({ "event": "sync_start" }),
            &["SYNC START".to_owned()],
        );
    }

    pub fn emit_sync_ok(&self) {
        self.emit(
            EventKind::SyncLifecycle,
            &json!({ "event": "sync_ok" }),
            &["SYNC OK".to_owned()],
        );
    }
    /// This pass made progress, but one or more local sources were not
    /// safely uploadable. It is neither a terminal error nor full sync OK.
    /// `held_links` names files that wait for the removal of a foreign hard link.
    pub fn emit_sync_deferred(&self,held_links:&[String]) {
        let mut event=json!({"event":"sync_deferred"});
        let mut lines=vec!["SYNC DEFERRED".to_owned()];
        if !held_links.is_empty(){
            event["held_links"]=json!(held_links);
            lines.extend(held_links.iter().map(|path|format!("FILE ON HOLD {}",json!({"path":path,"reason":"foreign_hard_link"}))));
        }
        self.emit(EventKind::SyncLifecycle,&event,&lines);
    }

    pub fn emit_sync_paused(&self, paused: bool) {
        let (event, line) = if paused {
            ("sync_paused", "SYNC PAUSED")
        } else {
            ("sync_resumed", "SYNC RESUMED")
        };
        self.emit(
            EventKind::SyncLifecycle,
            &json!({ "event": event, "paused": paused }),
            &[line.to_owned()],
        );
    }

    pub fn emit_auto_repair(&self, category: &str, action: &str, repaired: bool, detail: &str) {
        let cat = sanitize_single_line(category);
        let act = sanitize_single_line(action);
        let det = sanitize_single_line(detail);
        let payload = json!({
            "event": "auto_repair",
            "category": cat,
            "action": act,
            "repaired": repaired,
            "detail": det,
        });
        let line = format!("AUTO REPAIR {payload}");
        self.emit(EventKind::SyncLifecycle, &payload, &[line]);
    }

    pub fn emit_sync_error(&self, msg: &str) {
        let clean = sanitize_single_line(msg);
        self.emit(
            EventKind::SyncError,
            &json!({ "event": "sync_error", "message": clean }),
            &[format!("SYNC ERROR: {clean}")],
        );
    }

    pub fn emit_sync_status_error(&self, state: &str, reason: Option<&str>, msg: &str) {
        self.emit_classified_status_error(state, reason, msg, None);
    }

    // Optional fixed category travels in the same binary frame as the error.
    // Keep reason and the CLI spelling unchanged for existing consumers.
    fn emit_classified_status_error(&self, state: &str, reason: Option<&str>, msg: &str, category: Option<&'static str>) {
        let clean = sanitize_single_line(msg);
        let reason_clean = reason
            .map(sanitize_single_line)
            .filter(|r| !r.is_empty());

        let mut status_obj = Map::new();
        status_obj.insert("state".into(), Value::String(sanitize_single_line(state)));
        if let Some(ref r) = reason_clean {
            status_obj.insert("reason".into(), Value::String(r.clone()));
        }

        let mut binary_obj = status_obj.clone();
        if let Some(category) = category {
            binary_obj.insert("category".into(), Value::String(category.to_owned()));
        }
        binary_obj.insert("event".into(), Value::String("sync_status_error".into()));
        binary_obj.insert("message".into(), Value::String(clean.clone()));

        let status_json = serde_json::to_string(&Value::Object(status_obj))
            .unwrap_or_else(|_| r#"{"state":"error"}"#.to_owned());
        let error_line = match &reason_clean {
            Some(r) if !clean.starts_with(r.as_str()) => format!("SYNC ERROR {r}: {clean}"),
            _ => format!("SYNC ERROR: {clean}"),
        };

        self.emit(
            EventKind::SyncError,
            &Value::Object(binary_obj),
            &[format!("SYNC STATUS {status_json}"), error_line],
        );
    }

    pub fn emit_sync_summary(&self, files: u64, bytes: u64, extra: Option<&Value>) {
        let mut obj = Map::new();
        obj.insert("files".into(), Value::from(files));
        obj.insert("bytes".into(), Value::from(bytes));
        if let Some(Value::Object(extra_map)) = extra {
            for (k, v) in extra_map {
                if k != "files" && k != "bytes" {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        let payload = Value::Object(obj);
        let json_line = serde_json::to_string(&payload)
            .unwrap_or_else(|_| format!(r#"{{"files":{files},"bytes":{bytes}}}"#));
        self.emit(
            EventKind::SyncSummary,
            &payload,
            &[format!("SYNC SUMMARY {json_line}")],
        );
    }

    pub fn emit_activity(&self, path: &str, action: &str, kind: ItemKind, size: u64, time: u64) {
        let payload = json!({
            "path": path,
            "action": action,
            "kind": kind,
            "size": size,
            "time": time,
        });
        let json_line = serde_json::to_string(&payload).unwrap_or_default();
        self.emit(
            EventKind::Activity,
            &payload,
            &[format!("ACTIVITY {json_line}")],
        );
    }

    pub fn emit_transfer(
        &self,
        path: &str,
        phase: &str,
        direction: Option<&str>,
        completed: u64,
        total: Option<u64>,
        reused: Option<u64>,
    ) {
        let mut obj = Map::new();
        obj.insert("path".into(), Value::String(path.to_owned()));
        obj.insert("phase".into(), Value::String(phase.to_owned()));
        if let Some(dir) = direction {
            obj.insert("direction".into(), Value::String(dir.to_owned()));
        }
        obj.insert("completed_bytes".into(), Value::from(completed));
        obj.insert(
            "total_bytes".into(),
            match total {
                Some(t) => Value::from(t),
                None => Value::Null,
            },
        );
        if let Some(r) = reused {
            obj.insert("reused_bytes".into(), Value::from(r));
        }
        let payload = Value::Object(obj);
        let json_line = serde_json::to_string(&payload).unwrap_or_default();
        self.emit(
            EventKind::Transfer,
            &payload,
            &[format!("TRANSFER {json_line}")],
        );
    }

    pub fn emit_detach_start(&self) {
        self.emit(
            EventKind::SyncLifecycle,
            &json!({ "event": "detach_start" }),
            &["DETACH START".to_owned()],
        );
    }

    pub fn emit_detach_ok(&self) {
        self.emit(
            EventKind::SyncLifecycle,
            &json!({ "event": "detach_ok" }),
            &["DETACH OK".to_owned()],
        );
    }

    pub fn emit_detach_error(&self, msg: &str) {
        let clean = sanitize_single_line(msg);
        self.emit(
            EventKind::SyncError,
            &json!({ "event": "detach_error", "message": clean }),
            &[format!("DETACH ERROR: {clean}")],
        );
    }

    pub fn emit_startup_error(&self, payload: &Value) {
        let binary_payload = match payload {
            Value::Object(map) => {
                let mut cloned = map.clone();
                cloned
                    .entry("event".to_owned())
                    .or_insert_with(|| Value::String("startup_error".into()));
                Value::Object(cloned)
            }
            other => json!({ "event": "startup_error", "detail": other }),
        };
        let json_line = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
        self.emit(
            EventKind::SyncError,
            &binary_payload,
            &[format!("STARTUP ERROR {json_line}")],
        );
    }

    pub fn emit_provider_notice(&self, provider: &str, code: &str, payload: &Value) {
        let envelope = json!({
            "provider": provider,
            "code": code,
            "payload": payload,
        });
        let json_line = serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".to_owned());
        self.emit(
            EventKind::ProviderNotice,
            &envelope,
            &[format!("PROVIDER NOTICE {json_line}")],
        );
    }
}

static GLOBAL_SINK: OnceLock<EventSink> = OnceLock::new();
static ENV_AUTO_INIT: Once = Once::new();

fn global_sink() -> &'static EventSink {
    let sink = GLOBAL_SINK.get_or_init(EventSink::stdout);
    ENV_AUTO_INIT.call_once(|| {
        if !sink.is_binary_connected() && !sink.is_failed() {
            if let Ok(pipe_path) = std::env::var(EVENT_PIPE_ENV) {
                let trimmed = pipe_path.trim();
                if !trimmed.is_empty() {
                    if let Err(err) = connect_event_pipe_fail_closed(sink, trimmed) {
                        eprintln!(
                            "Binary event pipe IPC failed to connect ({err:#}); refusing stdout fallback"
                        );
                    }
                }
            }
        }
    });
    sink
}

fn connect_event_pipe_fail_closed(sink: &EventSink, pipe_path: &str) -> Result<()> {
    if let Err(err) = connect_global_event_pipe(sink, pipe_path) {
        sink.set_failed(format!("{err:#}"));
        return Err(err);
    }
    Ok(())
}

fn connect_global_event_pipe(sink: &EventSink, pipe_path: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let file = open_event_pipe(pipe_path)?;
        sink.set_desktop_pipe(file);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (sink, pipe_path);
        validate_event_pipe_name(pipe_path)?;
        anyhow::bail!("Windows named event pipe is only supported on Windows")
    }
}

/// Initialize the process-wide `CSAE` v1 binary event pipe sink.
///
/// Connects to the desktop's named pipe (typically `\\.\pipe\cloudsync-events-*`).
/// Once connected, all `emit_*` functions write atomic `CSAE` v1 binary frames.
/// If connection fails, the global sink enters the fail-closed `Failed` state and
/// NEVER falls back to `stdout`.
pub fn init_event_pipe(pipe_path: &str) -> Result<()> {
    let sink = GLOBAL_SINK.get_or_init(EventSink::stdout);
    if let Err(err) = connect_event_pipe_fail_closed(sink, pipe_path) {
        eprintln!("Binary event pipe IPC failed to connect ({err:#}); refusing stdout fallback");
        return Err(err);
    }
    Ok(())
}

/// Initialize the binary event pipe from `CLOUDSYNC_EVENT_PIPE` if set.
///
/// Returns `Ok(true)` if the environment variable was set and the pipe connected,
/// `Ok(false)` if the variable was unset or empty, or `Err(_)` if connection failed
/// (in which case the global sink is marked `Failed` and stdout fallback is refused).
pub fn init_event_pipe_from_env() -> Result<bool> {
    match std::env::var(EVENT_PIPE_ENV) {
        Ok(value) if !value.trim().is_empty() => {
            init_event_pipe(value.trim())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Return `true` if the global emitter is currently writing to a connected
/// binary `CSAE` v1 event pipe.
pub fn is_event_pipe_connected() -> bool {
    global_sink().is_binary_connected()
}

/// A fixed, non-secret last milestone for the desktop if the worker exits
/// before it can send a terminal CSAE frame. Never forward arbitrary errors.
pub fn connection_checkpoint(key: &'static str) {
    if is_event_pipe_connected() && matches!(key, "volume" | "owner" | "events" | "root" |
        "shell" | "filter" | "connected" | "scope" | "ready" | "restore" | "capabilities" | "watch") {
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(), "CloudSync connection checkpoint: {key}");
    }
}

/// Return `true` if the global emitter failed to connect or disconnected and is
/// currently in fail-closed mode (dropping events instead of writing to stdout).
pub fn is_event_pipe_failed() -> bool {
    global_sink().is_failed()
}

pub fn emit_sync_start() {
    global_sink().emit_sync_start();
}

pub fn emit_sync_ok() {
    global_sink().emit_sync_ok();
}
pub fn emit_sync_deferred(held_links:&[String]){global_sink().emit_sync_deferred(held_links);}

pub fn emit_sync_paused(paused: bool) {
    global_sink().emit_sync_paused(paused);
}

pub fn emit_auto_repair(category: &str, action: &str, repaired: bool, detail: &str) {
    global_sink().emit_auto_repair(category, action, repaired, detail);
}

pub fn emit_sync_error(msg: &str) {
    global_sink().emit_sync_error(msg);
}

pub fn emit_sync_status_error(state: &str, reason: Option<&str>, msg: &str) {
    global_sink().emit_sync_status_error(state, reason, msg);
}

#[doc(hidden)] pub fn emit_classified_sync_error(state: &str, category: &'static str, msg: &str) {
    global_sink().emit_classified_status_error(state, None, msg, Some(category));
}

pub fn emit_sync_summary(files: u64, bytes: u64, extra: Option<&Value>) {
    global_sink().emit_sync_summary(files, bytes, extra);
}

/// Activity for a catalog/placeholder change. The logical size does not
/// establish a content transfer. Actual cache reads report their own events.
#[doc(hidden)] pub const CLOUD_ENTRY_SYNCED: &str = "cloud-entry-synced";
#[doc(hidden)] pub const ENTRY_MOVED: &str = "entry-moved";

pub fn emit_activity(path: &str, action: &str, kind: ItemKind, size: u64, time: u64) {
    global_sink().emit_activity(path, action, kind, size, time);
}

pub fn emit_transfer(
    path: &str,
    phase: &str,
    direction: Option<&str>,
    completed: u64,
    total: Option<u64>,
    reused: Option<u64>,
) {
    global_sink().emit_transfer(path, phase, direction, completed, total, reused);
}

/// Cloud Files operations have an independent lifetime from the sync pass.
/// A range request can overlap another range or an upload of the same path.
#[cfg(windows)]
#[doc(hidden)] pub fn emit_cache_transfer(path:&str,id:u64,phase:&str,direction:&str,done:u64,total:Option<u64>) {
    let payload=serde_json::json!({"path":path,"operation_id":id,"phase":phase,
        "direction":direction,"completed_bytes":done,"total_bytes":total});
    global_sink().emit(EventKind::Transfer,&payload,&[]);
}

pub fn emit_detach_start() {
    global_sink().emit_detach_start();
}

pub fn emit_detach_ok() {
    global_sink().emit_detach_ok();
}

pub fn emit_detach_error(msg: &str) {
    global_sink().emit_detach_error(msg);
}

pub fn emit_startup_error(payload: &Value) {
    global_sink().emit_startup_error(payload);
}

pub fn emit_provider_notice(provider: &str, code: &str, payload: &Value) {
    global_sink().emit_provider_notice(provider, code, payload);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn snapshot(&self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn parse_all_frames(mut bytes: &[u8]) -> Vec<(EventKind, Value)> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let hdr = decode_header(&bytes[..EVENT_HEADER_LEN]).unwrap();
            assert_eq!(hdr.flags, 0);
            let end = EVENT_HEADER_LEN + hdr.length;
            let (kind, payload) = decode_frame(&bytes[..end]).unwrap();
            assert_eq!(kind, hdr.kind);
            let json_val: Value = serde_json::from_slice(&payload).unwrap();
            out.push((kind, json_val));
            bytes = &bytes[end..];
        }
        out
    }

    #[test]
    fn csae_v1_frame_roundtrip_and_header_validation() {
        let payload = br#"{"event":"sync_start"}"#;
        let frame = encode_frame(EventKind::SyncLifecycle, payload).unwrap();
        assert_eq!(&frame[0..4], b"CSAE");
        assert_eq!(frame[4], 1);
        assert_eq!(frame[5], 1);
        assert_eq!(u16::from_le_bytes([frame[6], frame[7]]), 0);
        assert_eq!(
            u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]) as usize,
            payload.len()
        );

        let (kind, decoded) = decode_frame(&frame).unwrap();
        assert_eq!(kind, EventKind::SyncLifecycle);
        assert_eq!(decoded, payload);

        // Reject invalid magic, version, kind, truncated, and oversize headers.
        let mut bad_magic = frame.clone();
        bad_magic[0] = b'X';
        assert!(decode_frame(&bad_magic).is_err());

        let mut bad_ver = frame.clone();
        bad_ver[4] = 2;
        assert!(decode_frame(&bad_ver).is_err());

        let mut bad_kind = frame.clone();
        bad_kind[5] = 99;
        assert!(decode_frame(&bad_kind).is_err());

        assert!(decode_frame(&frame[..frame.len() - 1]).is_err());
        assert!(decode_header(&[0u8; 4]).is_err());

        let mut oversize = [0u8; EVENT_HEADER_LEN];
        oversize[0..4].copy_from_slice(&EVENT_MAGIC);
        oversize[4] = EVENT_VERSION;
        oversize[5] = EventKind::Activity as u8;
        oversize[8..12].copy_from_slice(&((MAX_EVENT_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(decode_header(&oversize).is_err());
    }

    #[test]
    fn classified_error_and_retained_paths_stay_in_order_and_keep_public_message() {
        let buf = SharedBuf::default();
        let sink = EventSink::binary_writer(buf.clone());
        let message = "WPS watch stage synchronization (reconciliation-required)";
        sink.emit_activity("Root/docs", "wps-retained-remote-dir", ItemKind::Dir, 0, 42);
        sink.emit_classified_status_error("permanent-error", None, message, Some("upload-metadata-mismatch"));
        sink.emit_sync_summary(2, 30, Some(&json!({"retained_remote_directories": 1})));
        sink.emit_sync_summary(3, 31, Some(&json!({"retained_remote_directories": 0})));
        let frames = parse_all_frames(&buf.snapshot());
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].1["path"], "Root/docs");
        assert_eq!(frames[0].1["action"], "wps-retained-remote-dir");
        assert_eq!(frames[1], (EventKind::SyncError, json!({
            "event": "sync_status_error", "state": "permanent-error",
            "category": "upload-metadata-mismatch", "message": message
        })));
        assert_eq!(frames[2].1["retained_remote_directories"], 1);
        assert_eq!(frames[3].1["retained_remote_directories"], 0);

        let buf = SharedBuf::default();
        let sink = EventSink::text_writer(buf.clone());
        sink.emit_classified_status_error("error", None, message, Some("local-io"));
        assert_eq!(String::from_utf8(buf.snapshot()).unwrap(),
            format!("SYNC STATUS {{\"state\":\"error\"}}\nSYNC ERROR: {message}\n"));
    }

    #[test]
    fn source_deferred_is_distinct_from_completion_and_error(){
        let binary=SharedBuf::default();EventSink::binary_writer(binary.clone()).emit_sync_deferred(&[]);
        assert_eq!(parse_all_frames(&binary.snapshot()),vec![(EventKind::SyncLifecycle,json!({"event":"sync_deferred"}))]);
        let text=SharedBuf::default();EventSink::text_writer(text.clone()).emit_sync_deferred(&[]);
        assert_eq!(String::from_utf8(text.snapshot()).unwrap(),"SYNC DEFERRED\n");
        let held=["/sync/a.txt".to_owned()];
        let binary=SharedBuf::default();EventSink::binary_writer(binary.clone()).emit_sync_deferred(&held);
        assert_eq!(parse_all_frames(&binary.snapshot()),vec![(EventKind::SyncLifecycle,json!({"event":"sync_deferred","held_links":["/sync/a.txt"]}))]);
        let text=SharedBuf::default();EventSink::text_writer(text.clone()).emit_sync_deferred(&held);
        assert_eq!(String::from_utf8(text.snapshot()).unwrap(),
            "SYNC DEFERRED\nFILE ON HOLD {\"path\":\"/sync/a.txt\",\"reason\":\"foreign_hard_link\"}\n");
    }
    #[test]
    fn binary_sink_emits_all_event_kinds_with_expected_json() {
        let buf = SharedBuf::default();
        let sink = EventSink::binary_writer(buf.clone());
        assert!(sink.is_binary_connected());

        sink.emit_sync_start();
        sink.emit_sync_ok();
        sink.emit_sync_paused(true);
        sink.emit_sync_paused(false);
        sink.emit_sync_error("network\ntimeout");
        sink.emit_sync_status_error("permanent-error", Some("S3_PUBLICATION_UNRESOLVED"), "held");
        sink.emit_sync_summary(
            42,
            1024,
            Some(&json!({"ordinary_mode": "visible-local", "files": 999})),
        );
        sink.emit_activity("docs/a.txt", "upload", ItemKind::File, 512, 1_700_000_000);
        sink.emit_activity("docs/sub", "create", ItemKind::Dir, 0, 1_700_000_001);
        sink.emit_transfer("docs/a.txt", "progress", Some("upload"), 256, Some(512), Some(64));
        sink.emit_detach_start();
        sink.emit_detach_ok();
        sink.emit_detach_error("busy");
        sink.emit_startup_error(&json!({"backend": "wps", "stage": "auth", "code": "expired"}));
        sink.emit_provider_notice("onedrive", "delta_reset", &json!({"reason": "resync"}));

        let frames = parse_all_frames(&buf.snapshot());
        assert_eq!(frames.len(), 15);

        assert_eq!(frames[0], (EventKind::SyncLifecycle, json!({"event": "sync_start"})));
        assert_eq!(frames[1], (EventKind::SyncLifecycle, json!({"event": "sync_ok"})));
        assert_eq!(
            frames[2],
            (EventKind::SyncLifecycle, json!({"event": "sync_paused", "paused": true}))
        );
        assert_eq!(
            frames[3],
            (EventKind::SyncLifecycle, json!({"event": "sync_resumed", "paused": false}))
        );
        assert_eq!(
            frames[4],
            (EventKind::SyncError, json!({"event": "sync_error", "message": "network timeout"}))
        );
        assert_eq!(
            frames[5],
            (
                EventKind::SyncError,
                json!({
                    "event": "sync_status_error",
                    "state": "permanent-error",
                    "reason": "S3_PUBLICATION_UNRESOLVED",
                    "message": "held"
                })
            )
        );
        // Extra fields must not override authoritative files/bytes counts.
        assert_eq!(
            frames[6],
            (
                EventKind::SyncSummary,
                json!({"files": 42, "bytes": 1024, "ordinary_mode": "visible-local"})
            )
        );
        assert_eq!(
            frames[7],
            (
                EventKind::Activity,
                json!({
                    "path": "docs/a.txt",
                    "action": "upload",
                    "kind": "file",
                    "size": 512,
                    "time": 1_700_000_000u64
                })
            )
        );
        assert_eq!(frames[8].1["kind"], "dir");
        assert_eq!(
            frames[9],
            (
                EventKind::Transfer,
                json!({
                    "path": "docs/a.txt",
                    "phase": "progress",
                    "direction": "upload",
                    "completed_bytes": 256,
                    "total_bytes": 512,
                    "reused_bytes": 64
                })
            )
        );
        assert_eq!(frames[10], (EventKind::SyncLifecycle, json!({"event": "detach_start"})));
        assert_eq!(frames[11], (EventKind::SyncLifecycle, json!({"event": "detach_ok"})));
        assert_eq!(
            frames[12],
            (EventKind::SyncError, json!({"event": "detach_error", "message": "busy"}))
        );
        assert_eq!(frames[13].0, EventKind::SyncError);
        assert_eq!(frames[13].1["event"], "startup_error");
        assert_eq!(frames[13].1["backend"], "wps");
        assert_eq!(
            frames[14],
            (
                EventKind::ProviderNotice,
                json!({"provider": "onedrive", "code": "delta_reset", "payload": {"reason": "resync"}})
            )
        );
    }

    #[test]
    fn stdout_text_fallback_matches_exact_legacy_protocol_lines() {
        let buf = SharedBuf::default();
        let sink = EventSink::text_writer(buf.clone());

        sink.emit_sync_start();
        sink.emit_sync_ok();
        sink.emit_sync_paused(true);
        sink.emit_sync_paused(false);
        sink.emit_sync_error("line1\r\nline2");
        sink.emit_sync_status_error("permanent-error", Some("WEBDAV_MOVE_UNRESOLVED"), "preserve both");
        sink.emit_sync_summary(3, 4096, None);
        sink.emit_activity("note.md", "download", ItemKind::File, 128, 12345);
        sink.emit_transfer("note.md", "start", None, 0, None, None);
        sink.emit_detach_start();
        sink.emit_detach_ok();
        sink.emit_detach_error("offline");
        sink.emit_startup_error(&json!({"backend": "wps", "stage": "root", "code": "missing"}));

        let output = String::from_utf8(buf.snapshot()).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines[0], "SYNC START");
        assert_eq!(lines[1], "SYNC OK");
        assert_eq!(lines[2], "SYNC PAUSED");
        assert_eq!(lines[3], "SYNC RESUMED");
        assert_eq!(lines[4], "SYNC ERROR: line1 line2");
        assert!(lines[5].starts_with("SYNC STATUS "));
        let status_json: Value = serde_json::from_str(&lines[5]["SYNC STATUS ".len()..]).unwrap();
        assert_eq!(status_json["state"], "permanent-error");
        assert_eq!(status_json["reason"], "WEBDAV_MOVE_UNRESOLVED");
        assert_eq!(lines[6], "SYNC ERROR WEBDAV_MOVE_UNRESOLVED: preserve both");

        let summary_json: Value = serde_json::from_str(&lines[7]["SYNC SUMMARY ".len()..]).unwrap();
        assert_eq!(summary_json, json!({"files": 3, "bytes": 4096}));

        let act_json: Value = serde_json::from_str(&lines[8]["ACTIVITY ".len()..]).unwrap();
        assert_eq!(act_json["kind"], "file");
        assert_eq!(act_json["path"], "note.md");

        let xfer_json: Value = serde_json::from_str(&lines[9]["TRANSFER ".len()..]).unwrap();
        assert_eq!(xfer_json["phase"], "start");
        assert_eq!(xfer_json["completed_bytes"], 0);
        assert!(xfer_json["total_bytes"].is_null());
        assert!(xfer_json.get("direction").is_none());

        assert_eq!(lines[10], "DETACH START");
        assert_eq!(lines[11], "DETACH OK");
        assert_eq!(lines[12], "DETACH ERROR: offline");
        assert!(lines[13].starts_with("STARTUP ERROR "));
    }

    #[test]
    fn pipe_name_validation_rejects_traversal_and_bad_prefixes() {
        assert!(validate_event_pipe_name(r"\\.\pipe\cloudsync-events-1234abcd").is_ok());
        assert!(validate_event_pipe_name(r"C:\Temp\not-a-pipe").is_err());
        assert!(validate_event_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_event_pipe_name(r"\\.\pipe\..\evil").is_err());
        assert!(validate_event_pipe_name(r"\\.\pipe\bad/slash").is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stalled_desktop_does_not_pin_progress_callbacks_or_starve_the_result() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(128);
        let sink = Arc::new(EventSink::stdout());
        sink.set_desktop_pipe(DesktopPipe { tx, failure: Default::default() });
        let producer = sink.clone();
        // No consumer or acknowledgement until all progress callbacks returned.
        tokio::time::timeout(std::time::Duration::from_secs(3), cloudsync_transfer_io::task(move || {
            for n in 1..=200 {
                producer.emit_transfer("a.exe", "progress", Some("upload"), n, Some(200), None);
            }
        })).await.expect("progress callback waited on the UI");
        assert_eq!(rx.len(), 96);
        sink.emit_transfer("a.exe", "complete", Some("upload"), 200, Some(200), None);
        for i in 0..97 {
            let (frame, _) = rx.try_recv().unwrap();
            let payload: Value = serde_json::from_slice(&frame[EVENT_HEADER_LEN..]).unwrap();
            assert_eq!(payload["phase"], if i == 96 { "complete" } else { "progress" });
        }
        assert!(sink.is_binary_connected());
        drop(rx);
        sink.emit_transfer("a.exe", "progress", Some("upload"), 1, Some(2), None);
        assert!(!sink.is_binary_connected(), "closed pipe must still fail closed");
    }

    #[cfg(windows)]
    #[test]
    fn windows_named_pipe_client_roundtrips_csae_frames() {
        use tokio::io::AsyncReadExt;
        use tokio::net::windows::named_pipe::ServerOptions;

        let pipe_name = format!(
            r"\\.\pipe\cloudsync-events-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        );
        let server_pipe_name = pipe_name.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);

        let reader_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut server = ServerOptions::new()
                    .first_pipe_instance(true)
                    .create(&server_pipe_name)
                    .unwrap();
                let _ = ready_tx.send(());
                server.connect().await.unwrap();
                let mut buf = Vec::new();
                server.read_to_end(&mut buf).await.unwrap();
                buf
            })
        });

        ready_rx.recv().unwrap();
        let file = open_event_pipe(&pipe_name).unwrap();
        let sink = EventSink::stdout();
        sink.set_desktop_pipe(file);
        sink.emit_sync_start();
        sink.emit_activity("hello.txt", "upload", ItemKind::File, 7, 42);
        sink.emit_sync_ok();
        drop(sink);

        let received = reader_thread.join().unwrap();
        let frames = parse_all_frames(&received);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0], (EventKind::SyncLifecycle, json!({"event": "sync_start"})));
        assert_eq!(frames[1].0, EventKind::Activity);
        assert_eq!(frames[1].1["path"], "hello.txt");
        assert_eq!(frames[2], (EventKind::SyncLifecycle, json!({"event": "sync_ok"})));
    }

    #[test]
    fn broken_binary_pipe_fails_closed_without_stdout_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BrokenWriter {
            attempts: Arc<AtomicUsize>,
            fail_on_flush: bool,
        }

        impl Write for BrokenWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                if self.fail_on_flush {
                    Ok(buf.len())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated broken event pipe",
                    ))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.fail_on_flush {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated broken event pipe on flush",
                    ))
                } else {
                    Ok(())
                }
            }
        }

        // Write failure transitions sink to Failed and drops subsequent writes.
        let write_attempts = Arc::new(AtomicUsize::new(0));
        let sink = EventSink::binary_writer(BrokenWriter {
            attempts: write_attempts.clone(),
            fail_on_flush: false,
        });
        assert!(sink.is_binary_connected());
        assert!(!sink.is_failed());
        sink.emit_sync_start();
        assert!(!sink.is_binary_connected());
        assert!(sink.is_failed());
        assert!(sink
            .failure_reason()
            .unwrap_or_default()
            .contains("simulated broken event pipe"));
        assert_eq!(write_attempts.load(Ordering::SeqCst), 1);

        // Subsequent events must NOT touch the broken writer and must stay in Failed (never Stdout).
        sink.emit_sync_ok();
        sink.emit_sync_error("must never reach stdout");
        assert!(!sink.is_binary_connected());
        assert!(sink.is_failed());
        assert_eq!(write_attempts.load(Ordering::SeqCst), 1);

        // Flush failure also fails closed.
        let flush_attempts = Arc::new(AtomicUsize::new(0));
        let flush_sink = EventSink::binary_writer(BrokenWriter {
            attempts: flush_attempts.clone(),
            fail_on_flush: true,
        });
        flush_sink.emit_sync_start();
        assert!(flush_sink.is_failed());
        assert!(flush_sink
            .failure_reason()
            .unwrap_or_default()
            .contains("on flush"));
        flush_sink.emit_activity("ignored.txt", "upload", ItemKind::File, 1, 2);
        assert_eq!(flush_attempts.load(Ordering::SeqCst), 1);

        // Failed initial pipe connect marks the sink Failed (never Stdout) and returns Err.
        let connect_sink = EventSink::stdout();
        let missing_pipe = format!(
            r"\\.\pipe\cloudsync-events-does-not-exist-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        );
        assert!(connect_event_pipe_fail_closed(&connect_sink, &missing_pipe).is_err());
        assert!(!connect_sink.is_binary_connected());
        assert!(connect_sink.is_failed());
        connect_sink.emit_sync_error("must be dropped, never printed to stdout");
        assert!(connect_sink.is_failed());
    }
}
