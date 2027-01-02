//! Binary pipes connecting the native server to its parent indexer.
//! Small replies are inline; larger replies may refer to an owned shared-memory slot.
use crate::indexer_shared_memory::{self as shared, Reader};
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}},
    time::Duration,
};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt}, sync::{mpsc, oneshot, watch}};

const MAX_REQUEST: usize = 1024 * 1024;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const SLOTS: usize = 8;
const SHARED_FLAG: u8 = 0x80;

pub(crate) struct Reply {
    pub status: axum::http::StatusCode,
    pub mime: Option<&'static str>,
    pub bytes: Vec<u8>,
}

struct PendingCall {
    sender: oneshot::Sender<Reply>,
    slot: Option<usize>,
    limit: usize,
}

#[derive(Default)]
struct Reservations {
    entries: HashMap<u64, PendingCall>,
    slots: [bool; shared::SLOTS],
}

impl Reservations {
    fn reserve(&mut self, id: u64, sender: oneshot::Sender<Reply>, limit: usize, mapped: bool) -> Result<Option<usize>> {
        ensure!(self.entries.len() < SLOTS, "document indexer is busy");
        ensure!(!self.entries.contains_key(&id), "duplicate request identifier");
        let slot = if mapped && limit >= shared::THRESHOLD {
            self.slots.iter().position(|used| !used)
        } else { None };
        if let Some(slot) = slot {
            self.slots[slot] = true;
        }
        self.entries.insert(id, PendingCall { sender, slot, limit });
        Ok(slot)
    }

    fn remove(&mut self, id: u64) -> Option<PendingCall> {
        let call = self.entries.remove(&id)?;
        if let Some(slot) = call.slot {
            self.slots[slot] = false;
        }
        Some(call)
    }
}

type Pending = Arc<Mutex<Reservations>>;

pub(crate) struct Pipe {
    outgoing: mpsc::Sender<Vec<u8>>,
    pending: Pending,
    closed: watch::Sender<bool>,
    sequence: AtomicU64,
    mapped: bool,
}

fn close(closed: &watch::Sender<bool>, pending: &Pending) {
    closed.send_replace(true);
    if let Ok(mut pending) = pending.lock() {
        *pending = Reservations::default();
    }
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> Result<()> {
    writer.write_all(&u32::try_from(frame.len())?.to_le_bytes()).await?;
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

struct Frame {
    id: u64,
    status: axum::http::StatusCode,
    mime: Option<&'static str>,
    payload: Payload,
}

enum Payload {
    Inline(Vec<u8>),
    Shared { slot: usize, length: usize },
}

fn response_length(length: [u8; 4]) -> Result<usize> {
    let length = u32::from_le_bytes(length) as usize;
    ensure!((11..=MAX_RESPONSE + 11).contains(&length), "invalid indexer response length");
    Ok(length)
}

struct Header {
    id: u64,
    status: axum::http::StatusCode,
    mime: Option<&'static str>,
    shared: bool,
}

impl Header {
    fn parse(header: [u8; 11], length: usize) -> Result<Self> {
        let id = u64::from_le_bytes(header[..8].try_into()?);
        let status = axum::http::StatusCode::from_u16(u16::from_le_bytes(header[8..10].try_into()?))?;
        let mime = match header[10] & !SHARED_FLAG {
            0 => None,
            1 => Some("application/json"),
            2 => Some("image/png"),
            3 => Some("image/jpeg"),
            _ => anyhow::bail!("invalid indexer response type"),
        };
        let shared = header[10] & SHARED_FLAG != 0;
        ensure!(!shared || length == 19, "invalid shared memory descriptor length");
        Ok(Self { id, status, mime, shared })
    }

    fn finish(self, bytes: Vec<u8>) -> Result<Frame> {
        let payload = if self.shared {
            Payload::Shared {
                slot: u32::from_le_bytes(bytes[..4].try_into()?) as usize,
                length: u32::from_le_bytes(bytes[4..].try_into()?) as usize,
            }
        } else {
            Payload::Inline(bytes)
        };
        Ok(Frame { id: self.id, status: self.status, mime: self.mime, payload })
    }
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
    let mut length = [0; 4];
    reader.read_exact(&mut length).await?;
    let length = response_length(length)?;
    let mut header = [0; 11];
    reader.read_exact(&mut header).await?;
    let header = Header::parse(header, length)?;
    let mut bytes = vec![0; length - 11];
    reader.read_exact(&mut bytes).await?;
    header.finish(bytes)
}

fn deliver(frame: Frame, pending: &Pending, mapping: &mut Option<Reader>) -> Result<()> {
    let mut pending = pending.lock().map_err(|_| anyhow::anyhow!("document indexer pipe unavailable"))?;
    let call = pending.entries.get(&frame.id).context("unknown indexer response identifier")?;
    let bytes = match frame.payload {
        Payload::Inline(bytes) => bytes,
        Payload::Shared { slot, length } => {
            ensure!(call.slot == Some(slot) && length <= call.limit, "unexpected shared memory slot or length");
            mapping.as_mut().context("shared memory unavailable")?.consume(slot, frame.id, length)?
        }
    };
    ensure!(bytes.len() <= call.limit, "document indexer response too large");
    // Release the reservation only after the response has been consumed, even
    // if the original HTTP caller cancelled or timed out in the meantime.
    let call = pending.remove(frame.id).context("unknown indexer response identifier")?;
    let _ = call.sender.send(Reply { status: frame.status, mime: frame.mime, bytes });
    Ok(())
}

struct Session {
    receiver: mpsc::Receiver<Vec<u8>>,
    pending: Pending,
    closed: watch::Sender<bool>,
    mapping: Option<Reader>,
}

impl Drop for Session {
    fn drop(&mut self) {
        close(&self.closed, &self.pending);
    }
}

impl Session {
    // Race entire directions, never individual read_exact/write_all operations.
    // Losing a partial frame is only allowed when terminating the whole session.
    async fn pump(mut self, mut input: impl AsyncRead + Unpin, mut output: impl AsyncWrite + Unpin) {
        let Self { receiver, pending, mapping, .. } = &mut self;
        let read = async {
            while let Ok(frame) = read_frame(&mut input).await {
                if let Err(error) = deliver(frame, pending, mapping) {
                    eprintln!("DocumentIndexer IPC response: {error:#}");
                    break;
                }
            }
        };
        let write = async {
            while let Some(frame) = receiver.recv().await {
                if write_frame(&mut output, &frame).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = read => {}
            _ = write => {}
        }
    }
}

#[cfg(windows)]
struct Client(tokio::net::windows::named_pipe::NamedPipeClient);

#[cfg(windows)]
impl Client {
    fn connect() -> Result<Self> {
        let endpoint = std::env::var("CLOUDSYNC_DOCUMENT_INDEXER_IOCP_V1")
            .context("missing DocumentIndexer IOCP endpoint")?;
        Self::connect_endpoint(&endpoint)
    }

    fn connect_endpoint(endpoint: &str) -> Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode};
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let (pid, nonce) = endpoint.split_once('/').context("invalid DocumentIndexer endpoint")?;
        let pid = pid.parse::<u32>().context("invalid DocumentIndexer PID")?;
        ensure!(pid != 0 && nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid DocumentIndexer endpoint");
        let pipe = ClientOptions::new().open(format!(r"\\.\pipe\di-cloudsync-{nonce}"))?;
        let mut server = 0;
        // SAFETY: the client owns the live handle and server is writable.
        ensure!(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } != 0
            && server == pid, "unexpected DocumentIndexer pipe server");
        let info = pipe.info()?;
        ensure!(info.mode == PipeMode::Byte && info.max_instances == 1,
            "expected a single byte-stream DocumentIndexer pipe");
        Ok(Self(pipe))
    }
}

#[cfg(windows)]
impl Drop for Client {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        // Mio cancels reads but deliberately leaves writes pending on drop.
        // This private client cannot be reused. Request cancellation of both
        // directions. Mio owns each buffer/OVERLAPPED through its IOCP callback.
        unsafe {
            windows_sys::Win32::System::IO::CancelIoEx(self.0.as_raw_handle(), std::ptr::null());
        }
    }
}

// Compatibility for a single DocumentIndexer-owned child only. The Windows
// std::process parent opens the child ends synchronously. Neither duplicate
// handles nor an OVERLAPPED argument can change their creation mode.
#[cfg(windows)]
mod legacy {
    use super::*;
    use std::{
        future::Future,
        io,
        os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
        pin::Pin,
        ptr,
        sync::atomic::AtomicBool,
        task::{Context as TaskContext, Poll},
    };
    use tokio::{io::ReadBuf, time::Sleep};
    use windows_sys::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_NO_DATA, HANDLE},
        Storage::FileSystem::{ReadFile, WriteFile},
        System::Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe, SetNamedPipeHandleState, PIPE_NOWAIT},
    };

    static CLAIMED: AtomicBool = AtomicBool::new(false);
    pub(super) struct Lease;
    impl Drop for Lease {
        fn drop(&mut self) {
            CLAIMED.store(false, Ordering::Release);
        }
    }

    fn qualify(handle: HANDLE, write: bool) -> Result<u32> {
        // SAFETY: both callers hold the handle open during this call.
        let endpoint = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(handle) };
        ensure!(!cloudsync_base::windows_pipe::is_overlapped(endpoint, write)?,
            "PIPE=1 expects synchronous child stdio");
        let mut pid = 0;
        // SAFETY: both handles are owned for this handshake.
        ensure!(unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } != 0 && pid != 0,
            "cannot identify DocumentIndexer parent");
        Ok(pid)
    }

    fn nowait(file: &OwnedHandle) -> io::Result<()> {
        if unsafe { SetNamedPipeHandleState(file.as_raw_handle(), &PIPE_NOWAIT,
            ptr::null(), ptr::null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn open() -> Result<(Lease, ReaderEnd, WriterEnd)> {
        ensure!(CLAIMED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
            "DocumentIndexer stdio is already in use");
        let lease = Lease;
        let input = std::io::stdin().as_handle().try_clone_to_owned()?;
        let output = std::io::stdout().as_handle().try_clone_to_owned()?;
        ensure!(qualify(input.as_raw_handle(), false)? == qualify(output.as_raw_handle(), true)?,
            "DocumentIndexer pipe parents differ");
        // GENERIC_READ without FILE_WRITE_ATTRIBUTES is normal for Rust's
        // child stdin. Only that access failure allows exclusive peek/read.
        let peek = match nowait(&input) {
            Ok(()) => false,
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => true,
            Err(e) => return Err(e).context("configure DocumentIndexer input"),
        };
        nowait(&output).context("configure nonblocking DocumentIndexer output")?;
        Ok((lease, ReaderEnd { file: input, peek, wait: Wait::default() },
            WriterEnd { file: output, wait: Wait::default() }))
    }

    // A single timer per direction. Back off on an idle pipe, reset on
    // progress. A stalled writer cannot prevent the reader observing EOF.
    #[derive(Default)]
    struct Wait {
        timer: Option<Pin<Box<Sleep>>>,
        delay_ms: u64,
    }
    impl Wait {
        fn ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
            if let Some(timer) = self.timer.as_mut() {
                std::task::ready!(timer.as_mut().poll(cx));
                self.timer = None;
            }
            Poll::Ready(())
        }
        fn retry<T>(&mut self, cx: &mut TaskContext<'_>) -> Poll<T> {
            self.delay_ms = (self.delay_ms * 2).clamp(1, 25);
            self.timer = Some(Box::pin(tokio::time::sleep(Duration::from_millis(self.delay_ms))));
            if self.ready(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }

    pub(super) struct ReaderEnd {
        file: OwnedHandle,
        peek: bool,
        wait: Wait,
    }
    impl AsyncRead for ReaderEnd {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>)
            -> Poll<io::Result<()>>
        {
            if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
            std::task::ready!(self.wait.ready(cx));
            let handle = self.file.as_raw_handle();
            let mut size = buf.remaining().min(64 * 1024) as u32;
            if self.peek {
                // PIPE=1 reserves stdin exclusively for this reader. Do not
                // yield or allow a second consumer between Peek and ReadFile.
                // This is not a general nonblocking API for shared handles.
                let mut available = 0;
                if unsafe { PeekNamedPipe(handle, ptr::null_mut(), 0, ptr::null_mut(),
                    &mut available, ptr::null_mut()) } == 0 {
                    return Poll::Ready(Err(io::Error::last_os_error()));
                }
                if available == 0 { return self.wait.retry(cx); }
                size = size.min(available);
            }
            let mut n = 0;
            let target = buf.initialize_unfilled_to(size as usize);
            // No operation survives a synchronous call. Never request more
            // than the bytes just reported on a blocking input.
            if unsafe { ReadFile(handle, target.as_mut_ptr(), size, &mut n, ptr::null_mut()) } == 0 {
                let err = io::Error::last_os_error();
                if !self.peek && err.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                    return self.wait.retry(cx);
                }
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }
            self.wait.delay_ms = 0;
            buf.advance(n as usize);
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn legacy_exclusive_read_waits_for_each_fragment() -> Result<()> {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
        use tokio::net::windows::named_pipe::ServerOptions;
        use windows_sys::Win32::Foundation::GENERIC_READ;
        let name = format!(r"\\.\pipe\di-legacy-test-{}", std::process::id());
        let mut server = ServerOptions::new().access_inbound(false).first_pipe_instance(true)
            .max_instances(1).reject_remote_clients(true).create(&name)?;
        let file = OpenOptions::new().read(true).access_mode(GENERIC_READ).open(&name)?;
        assert_eq!(qualify(file.as_raw_handle(), false)?, std::process::id());
        let mut input = ReaderEnd { file: file.into(), peek: true, wait: Wait::default() };
        tokio::time::timeout(Duration::from_secs(3), async {
            server.connect().await?;
            let mut bytes = [0; 4];
            let producer = async {
                for byte in b"test" {
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    server.write_all(&[*byte]).await?;
                }
                Ok::<(), io::Error>(())
            };
            tokio::try_join!(producer, input.read_exact(&mut bytes))?;
            assert_eq!(&bytes, b"test");
            drop(server);
            assert!(input.read_exact(&mut bytes).await.is_err());
            Ok::<(), io::Error>(())
        }).await??;
        Ok(())
    }

    pub(super) struct WriterEnd {
        file: OwnedHandle,
        wait: Wait,
    }
    impl AsyncWrite for WriterEnd {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, bytes: &[u8])
            -> Poll<io::Result<usize>>
        {
            if bytes.is_empty() { return Poll::Ready(Ok(0)); }
            std::task::ready!(self.wait.ready(cx));
            let mut n = 0;
            let size = bytes.len().min(64 * 1024) as u32;
            if unsafe { WriteFile(self.file.as_raw_handle(), bytes.as_ptr(), size, &mut n,
                ptr::null_mut()) } == 0 {
                return Poll::Ready(Err(io::Error::last_os_error()));
            }
            if n == 0 { return self.wait.retry(cx); }
            self.wait.delay_ms = 0;
            Poll::Ready(Ok(n as usize))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            // No user-space buffering. FlushFileBuffers would wait for the peer.
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
}

impl Pipe {
    fn session(mapping: Option<Reader>) -> (Self, Session) {
        let (outgoing, receiver) = mpsc::channel(SLOTS);
        let pending: Pending = Arc::new(Mutex::new(Reservations::default()));
        let (closed, _) = watch::channel(false);
        let pipe = Self {
            outgoing, pending: pending.clone(), closed: closed.clone(),
            sequence: AtomicU64::new(1), mapped: mapping.is_some(),
        };
        (pipe, Session { receiver, pending, closed, mapping })
    }

    #[cfg(unix)]
    pub(crate) fn new(iocp: bool) -> Result<Self> {
        use std::os::fd::AsFd;
        use tokio::net::unix::pipe::{Receiver, Sender};
        ensure!(!iocp, "DocumentIndexer IOCP requires Windows");
        // The CLI constructs Server before entering its own runtime. Register
        // both FIFO ends with the shared reactor. The parent reserves stdio
        // exclusively for this protocol; dup shares O_NONBLOCK with fd 0/1.
        let runtime = cloudsync_transfer_io::runtime()?;
        let _entered = runtime.enter();
        let input = Receiver::from_owned_fd(std::io::stdin().as_fd().try_clone_to_owned()?)?;
        let output = Sender::from_owned_fd(std::io::stdout().as_fd().try_clone_to_owned()?)?;
        let (pipe, session) = Self::session(Reader::from_env());
        runtime.spawn(session.pump(input, output));
        Ok(pipe)
    }

    #[cfg(windows)]
    pub(crate) fn new_iocp(endpoint: &str) -> Result<Self> {
        let runtime = cloudsync_transfer_io::runtime()?;
        let _entered = runtime.enter();
        let mut client = Client::connect_endpoint(endpoint)?;
        let (pipe, session) = Self::session(Reader::from_env());
        runtime.spawn(async move {
            let (input, output) = tokio::io::split(&mut client.0);
            session.pump(input, output).await;
        });
        Ok(pipe)
    }

    #[cfg(windows)]
    pub(crate) fn new(iocp: bool) -> Result<Self> {
        if iocp {
            let runtime = cloudsync_transfer_io::runtime()?;
            let _entered = runtime.enter();
            let mut client = Client::connect()?;
            let (pipe, session) = Self::session(Reader::from_env());
            runtime.spawn(async move {
                let (input, output) = tokio::io::split(&mut client.0);
                session.pump(input, output).await;
            });
            return Ok(pipe);
        }
        ensure!(std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_IOCP_V1").is_none(),
            "DocumentIndexer IOCP endpoint requires PIPE=2");
        Self::legacy_windows()
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn new(_iocp: bool) -> Result<Self> {
        anyhow::bail!("DocumentIndexer pipes are unsupported on this platform")
    }

    #[cfg(windows)]
    fn legacy_windows() -> Result<Self> {
        let runtime = cloudsync_transfer_io::runtime()?;
        let (lease, input, output) = legacy::open()?;
        let (pipe, session) = Self::session(Reader::from_env());
        runtime.spawn(async move {
            let _exclusive_stdio = lease;
            session.pump(input, output).await;
        });
        Ok(pipe)
    }

    pub(crate) async fn call(&self, operation: &str, params: serde_json::Value, limit: usize) -> Result<Reply> {
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        ensure!(id != 0 && id != u64::MAX, "request identifier exhausted");
        let (sender, receiver) = oneshot::channel();
        {
            let mut pending = self.pending.lock().map_err(|_| anyhow::anyhow!("document indexer pipe unavailable"))?;
            ensure!(!*self.closed.borrow(), "document indexer pipe is closed");
            let slot = pending.reserve(id, sender, limit.min(MAX_RESPONSE), self.mapped)?;
            let request = (|| -> Result<Vec<u8>> {
                let json = serde_json::to_vec(&serde_json::json!({
                    "operation": operation, "params": params, "shared_slot": slot
                }))?;
                ensure!(json.len() <= MAX_REQUEST - 8, "document indexer request too large");
                let mut frame = Vec::with_capacity(json.len() + 8);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.extend_from_slice(&json);
                Ok(frame)
            })();
            if let Err(error) = request.and_then(|frame| self.outgoing.try_send(frame).context("document indexer pipe unavailable")) {
                pending.remove(id);
                return Err(error);
            }
        }
        // A timeout drops the receiving end, not the reservation. A late reply
        // must be consumed before its slot can be assigned to another request.
        Ok(tokio::time::timeout(Duration::from_secs(20), receiver).await??)
    }

    pub(crate) async fn wait_closed(&self) {
        let mut receiver = self.closed.subscribe();
        let _ = receiver.wait_for(|closed| *closed).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binary_frames_and_descriptor_bounds() {
        let mut frame = 7u64.to_le_bytes().to_vec();
        frame.extend_from_slice(&200u16.to_le_bytes());
        frame.push(2);
        frame.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &frame).await.unwrap();
        let frame = read_frame(&mut bytes.as_slice()).await.unwrap();
        assert_eq!(frame.id, 7);
        assert_eq!(frame.status, axum::http::StatusCode::OK);
        assert_eq!(frame.mime, Some("image/png"));
        assert!(matches!(frame.payload, Payload::Inline(data) if data == b"\x89PNG\r\n\x1a\n"));
        assert!(read_frame(&mut [255, 255, 255, 255].as_slice()).await.is_err());
        let mut descriptor = 8u64.to_le_bytes().to_vec();
        descriptor.extend_from_slice(&200u16.to_le_bytes());
        descriptor.push(SHARED_FLAG | 2);
        descriptor.extend_from_slice(&3u32.to_le_bytes());
        descriptor.extend_from_slice(&(shared::THRESHOLD as u32).to_le_bytes());
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &descriptor).await.unwrap();
        assert!(matches!(read_frame(&mut bytes.as_slice()).await.unwrap().payload,
            Payload::Shared { slot: 3, length: shared::THRESHOLD }));
        descriptor.pop();
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &descriptor).await.unwrap();
        assert!(read_frame(&mut bytes.as_slice()).await.is_err());
    }

    #[test]
    fn abandoned_calls_keep_reservations_until_reply() {
        let pending: Pending = Arc::new(Mutex::new(Reservations::default()));
        let mut receivers = Vec::new();
        for id in 1..=SLOTS as u64 {
            let (sender, receiver) = oneshot::channel();
            let slot = pending.lock().unwrap().reserve(id, sender, MAX_RESPONSE, true).unwrap();
            assert_eq!(slot, (id <= shared::SLOTS as u64).then_some(id as usize - 1));
            receivers.push(receiver);
        }
        drop(receivers);
        let (sender, _) = oneshot::channel();
        assert!(pending.lock().unwrap().reserve(9, sender, MAX_RESPONSE, true).is_err());
        let reply = Frame {
            id: 1, status: axum::http::StatusCode::OK, mime: None,
            payload: Payload::Inline(Vec::new()),
        };
        deliver(reply, &pending, &mut None).unwrap();
        let (sender, _) = oneshot::channel();
        assert_eq!(pending.lock().unwrap().reserve(9, sender, MAX_RESPONSE, true).unwrap(), Some(0));
        let reply = Frame {
            id: 9, status: axum::http::StatusCode::OK, mime: None,
            payload: Payload::Shared { slot: 1, length: shared::THRESHOLD },
        };
        assert!(deliver(reply, &pending, &mut None).is_err());
        assert!(pending.lock().unwrap().slots[0]);
    }

    #[tokio::test]
    async fn concurrent_pipe_calls_route_out_of_order_replies() {
        let (client, mut parent) = tokio::io::duplex(13);
        let (input, output) = tokio::io::split(client);
        let (pipe, session) = Pipe::session(None);
        tokio::spawn(session.pump(input, output));
        let responder = tokio::spawn(async move {
            let mut ids = Vec::new();
            for _ in 0..2 {
                let mut size = [0; 4];
                parent.read_exact(&mut size).await.unwrap();
                let mut request = vec![0; u32::from_le_bytes(size) as usize];
                parent.read_exact(&mut request).await.unwrap();
                let id = u64::from_le_bytes(request[..8].try_into().unwrap());
                let value: serde_json::Value = serde_json::from_slice(&request[8..]).unwrap();
                assert!(value["shared_slot"].is_null());
                ids.push((id, value["params"]["value"].as_str().unwrap().to_owned()));
            }
            for (id, value) in ids.into_iter().rev() {
                let mut response = id.to_le_bytes().to_vec();
                response.extend_from_slice(&200u16.to_le_bytes());
                response.push(1);
                response.extend_from_slice(value.as_bytes());
                write_frame(&mut parent, &response).await.unwrap();
            }
        });
        let (a, b) = tokio::join!(
            pipe.call("search", serde_json::json!({"value":"first"}), 64),
            pipe.call("search", serde_json::json!({"value":"second"}), 64)
        );
        assert_eq!(a.unwrap().bytes, b"first");
        assert_eq!(b.unwrap().bytes, b"second");
        responder.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), pipe.wait_closed()).await.unwrap();
    }

    #[tokio::test]
    async fn eof_releases_calls_even_when_parent_never_reads() {
        let (client, mut parent) = tokio::io::duplex(1);
        let (input, output) = tokio::io::split(client);
        let (pipe, session) = Pipe::session(None);
        let pump = tokio::spawn(session.pump(input, output));
        tokio::time::timeout(Duration::from_secs(2), async {
            let stop = async {
                parent.read_exact(&mut [0]).await.unwrap();
                parent.shutdown().await.unwrap();
            };
            let (reply, _) = tokio::join!(pipe.call("search", serde_json::Value::Null, 64), stop);
            assert!(reply.is_err());
            pipe.wait_closed().await;
            pump.await.unwrap();
            assert!(pipe.pending.lock().unwrap().entries.is_empty());
        }).await.unwrap();
    }
}
