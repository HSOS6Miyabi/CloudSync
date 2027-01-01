//! `dispatch_io`, the system's asynchronous file API. Darwin has no completion
//! queue for disk files: POSIX AIO cannot notify kqueue and allows 16 requests
//! per process. Here the system schedules every request and runs at most one per
//! disk at a time, whatever the file or part concurrency. This code starts no
//! thread and never waits in a blocking read or write.
//!
//! Requests of one disk are also handed over one at a time. When a request fails
//! with EBADF (wrong access mode, or a network share that lost its handles), the
//! system ends all requests queued for that disk, of any file, and reports them
//! as done without an error: a lost write looks complete and a lost read looks
//! like the end of the file. The handler cannot tell: the system passes no
//! remaining data for such a write. A request that is alone can only end itself.
use block2::RcBlock;
use dispatch2::{
    dispatch_io_handler_t, DispatchData, DispatchIO, DispatchIOCloseFlags, DispatchIOStreamType, DispatchQueue,
    DispatchQueueGlobalPriority, DispatchRetained, GlobalQueueIdentifier,
};
use std::{
    collections::VecDeque,
    ffi::{c_int, c_void},
    fs::File,
    io::{self, Seek},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    ptr,
    sync::{mpsc, Arc, Mutex},
};
use tokio::sync::oneshot;

/// By major device number, the system's own unit, for the whole process.
static DISKS: [Mutex<Disk>; 256] = [const {
    Mutex::new(Disk {
        busy: false,
        waiting: VecDeque::new(),
    })
}; 256];

/// A completion starts the next request. Waiting callers need not be polled for
/// that: one task may hold several requests and wait for the last of them.
struct Disk {
    busy: bool,
    waiting: VecDeque<Request>,
}

type Reply = io::Result<(Vec<u8>, usize)>;

/// Owned by the queue and then by the completion handler, so a caller that
/// stops waiting releases neither the buffer nor the disk too early.
struct Request {
    channel: DispatchRetained<DispatchIO>,
    offset: i64,
    write: bool,
    /// The bytes to write, or room for the bytes to read.
    data: Vec<u8>,
    filled: usize,
    reply: oneshot::Sender<Reply>,
}

pub(super) struct Port {
    channel: DispatchRetained<DispatchIO>,
    file: Arc<File>,
    /// The channel adds the cursor it found at creation to every offset.
    cursor: i64,
    disk: &'static Mutex<Disk>,
}

impl Drop for Port {
    fn drop(&mut self) {
        // No STOP flag: submitted operations finish before the file closes.
        self.channel.close(DispatchIOCloseFlags(0));
    }
}

fn handlers() -> DispatchRetained<DispatchQueue> {
    DispatchQueue::global_queue(GlobalQueueIdentifier::Priority(
        DispatchQueueGlobalPriority::Default,
    ))
}

impl Port {
    pub(super) fn open(file: &File, _: bool) -> io::Result<Arc<Self>> {
        // The system guards this descriptor against any other close, so the
        // channel owns a duplicate and gives it back through its last handler.
        let mut owned = file.try_clone()?;
        let metadata = owned.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "asynchronous file I/O needs a regular file",
            ));
        }
        let cursor = owned.stream_position()?;
        let fd = owned.as_raw_fd();
        let held = Arc::new(owned);
        let owned = Mutex::new(Some(held.clone()));
        let released = RcBlock::new(move |_: c_int| drop(owned.lock().unwrap().take()));
        // SAFETY: fd stays open until the system calls `released`.
        let channel = unsafe {
            DispatchIO::new(
                DispatchIOStreamType::DISPATCH_IO_RANDOM,
                fd,
                &handlers(),
                &released,
            )
        };
        let port = Self {
            channel,
            file: held,
            cursor: i64::try_from(cursor).map_err(io::Error::other)?,
            disk: &DISKS[(metadata.dev() >> 24) as u8 as usize],
        };
        // A barrier runs once the channel has read the cursor.
        let (ready, started) = mpsc::sync_channel(1);
        let barrier = RcBlock::new(move || {
            let _ = ready.send(());
        });
        // SAFETY: the system copies the block before returning.
        unsafe { port.channel.barrier(RcBlock::as_ptr(&barrier)) };
        drop(barrier);
        started
            .recv()
            .map_err(|_| io::Error::other("file channel did not start"))?;
        let mut shared = file;
        if shared.stream_position()? != cursor {
            return Err(io::Error::other("file cursor moved while opening it"));
        }
        Ok(Arc::new(port))
    }

    #[cfg(debug_assertions)]
    pub(super) fn file(&self) -> &File {
        &self.file
    }

    pub(super) async fn perform(&self, at: u64, data: Vec<u8>, write: bool) -> Reply {
        let end = at.checked_add(data.len() as u64);
        if end.is_none_or(|end| end > i64::MAX as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offset/length exceeds signed file offset range",
            ));
        }
        if data.is_empty() {
            return Ok((data, 0));
        }
        let mut data = data;
        let mut ended = false;
        loop {
            let (reply, received) = oneshot::channel();
            Request {
                channel: self.channel.clone(),
                offset: at as i64 - self.cursor,
                write,
                data,
                filled: 0,
                reply,
            }
            .submit(self.disk);
            let (back, done) = received
                .await
                .map_err(|_| io::Error::other("file completion lost"))??;
            if write || done != 0 || at >= self.file.metadata()?.len() {
                return Ok((back, done));
            }
            // The file may have grown after the read. It has data here now, so
            // only a second empty read is a failure.
            if ended {
                return Err(io::Error::other("the system ended a read before the end of the file"));
            }
            ended = true;
            data = back;
        }
    }
}

/// The running request is done; the disk is free for the next one.
fn advance(disk: &'static Mutex<Disk>) {
    loop {
        let mut state = disk.lock().unwrap();
        let Some(request) = state.waiting.pop_front() else {
            state.busy = false;
            return;
        };
        drop(state);
        // Nobody waits for it any more and it never started: leave it out.
        if !request.reply.is_closed() {
            return request.start(disk);
        }
    }
}

impl Request {
    fn submit(self, disk: &'static Mutex<Disk>) {
        let mut state = disk.lock().unwrap();
        if state.busy {
            return state.waiting.push_back(self);
        }
        state.busy = true;
        drop(state);
        self.start(disk);
    }

    fn start(mut self, disk: &'static Mutex<Disk>) {
        let (channel, offset, write) = (self.channel.clone(), self.offset, self.write);
        let len = self.data.len();
        let source = write.then(|| DispatchData::from_boxed(std::mem::take(&mut self.data).into()));
        let request = Mutex::new(Some(self));
        // Called one or more times, never concurrently for one request.
        // block2 cannot describe `bool` and dispatch objects, so the block is
        // declared with the C types of the same size and passed on below.
        let handler = RcBlock::new(move |done: u8, part: *mut c_void, error: c_int| {
            let mut state = request.lock().unwrap();
            let Some(current) = state.as_mut() else { return };
            // SAFETY: the system passes null or data valid during this call.
            let part = unsafe { part.cast::<DispatchData>().as_ref() };
            if let Some(part) = part.filter(|_| !write) {
                let (mut bytes, mut size) = (ptr::null(), 0);
                // SAFETY: `mapped` keeps the returned region alive.
                let mapped = unsafe { part.map(&mut bytes, &mut size) };
                if size > 0 {
                    let region = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), size) };
                    current.data[current.filled..][..size].copy_from_slice(region);
                    current.filled += size;
                }
                drop(mapped);
            }
            if done == 0 {
                return;
            }
            let Some(Request { data, filled, reply, .. }) = state.take() else { return };
            // For a write, `part` is what has not been written.
            let count = if write { len - part.map_or(0, |part| part.size()) } else { filled };
            let _ = reply.send(match error {
                0 => Ok((data, count)),
                code => Err(io::Error::from_raw_os_error(code)),
            });
            advance(disk);
        });
        let handler: dispatch_io_handler_t = RcBlock::as_ptr(&handler).cast();
        let queue = handlers();
        // SAFETY: the system copies the handler and retains the written data.
        // The handler only holds values that may move between threads.
        unsafe {
            match &source {
                Some(source) => channel.write(offset, source, &queue, handler),
                None => channel.read(offset, len, &queue, handler),
            }
        }
    }
}
