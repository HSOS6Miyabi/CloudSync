//! `dispatch_io`, the system's asynchronous file API. Darwin has no completion
//! queue for disk files: POSIX AIO cannot notify kqueue and allows 16 requests
//! per process. Here the system schedules every request and runs at most one per
//! disk at a time, whatever the file or part concurrency. This code starts no
//! thread and never waits in a blocking read or write.
use block2::RcBlock;
use dispatch2::{
    dispatch_io_handler_t, DispatchData, DispatchIO, DispatchIOCloseFlags, DispatchIOStreamType, DispatchQueue,
    DispatchQueueGlobalPriority, DispatchRetained, GlobalQueueIdentifier,
};
use std::{
    ffi::{c_int, c_void},
    fs::File,
    io::{self, Seek},
    os::fd::AsRawFd,
    ptr,
    sync::{mpsc, Arc, Mutex},
};
use tokio::sync::{oneshot, Semaphore, SemaphorePermit};

/// Requests handed to the system, over all files.
static SLOTS: Semaphore = Semaphore::const_new(128);

type Reply = io::Result<(Vec<u8>, usize)>;

/// Lives in the completion handler, so a caller that stops waiting releases
/// neither the buffer nor the slot before the system is done with them.
struct Request {
    data: Vec<u8>,
    filled: usize,
    reply: oneshot::Sender<Reply>,
    _slot: SemaphorePermit<'static>,
}

pub(super) struct Port {
    channel: DispatchRetained<DispatchIO>,
    /// The channel adds the cursor it found at creation to every offset.
    cursor: i64,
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
        if !owned.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "asynchronous file I/O needs a regular file",
            ));
        }
        let cursor = owned.stream_position()?;
        let fd = owned.as_raw_fd();
        let owned = Mutex::new(Some(owned));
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
            cursor: i64::try_from(cursor).map_err(io::Error::other)?,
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
        let slot = SLOTS.acquire().await.map_err(io::Error::other)?;
        self.submit(at as i64 - self.cursor, data, write, slot)
            .await
            .map_err(|_| io::Error::other("file completion lost"))?
    }

    fn submit(
        &self,
        offset: i64,
        data: Vec<u8>,
        write: bool,
        slot: SemaphorePermit<'static>,
    ) -> oneshot::Receiver<Reply> {
        let len = data.len();
        let (reply, received) = oneshot::channel();
        let (source, data) = if write {
            (Some(DispatchData::from_boxed(data.into())), Vec::new())
        } else {
            (None, data)
        };
        let request = Mutex::new(Some(Request {
            data,
            filled: 0,
            reply,
            _slot: slot,
        }));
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
            let Some(Request { data, filled, reply, _slot }) = state.take() else { return };
            let _ = reply.send(match error {
                0 => Ok((data, if write { len } else { filled })),
                code => Err(io::Error::from_raw_os_error(code)),
            });
        });
        let handler: dispatch_io_handler_t = RcBlock::as_ptr(&handler).cast();
        let queue = handlers();
        // SAFETY: the system copies the handler and retains the written data.
        // The handler only holds values that may move between threads.
        unsafe {
            match &source {
                Some(source) => self.channel.write(offset, source, &queue, handler),
                None => self.channel.read(offset, len, &queue, handler),
            }
        }
        received
    }
}
