//! Reopen the held file object (never a path) for overlapped I/O.
//! Windows delivers completions via the system thread pool's IOCP. No thread
//! waits for a file, and no completion runs a user progress or Shell callback.
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
    sync::Arc,
};
use tokio::sync::oneshot;
use windows_sys::Win32::{
    Foundation::{
        ERROR_HANDLE_EOF, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        ReOpenFile, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    },
    System::{
        Threading::{
            CancelThreadpoolIo, CloseThreadpoolIo, CreateThreadpoolIo, StartThreadpoolIo,
            PTP_CALLBACK_INSTANCE, PTP_IO,
        },
        IO::OVERLAPPED,
    },
};

pub(super) struct Port {
    file: Option<File>,
    io: PTP_IO,
}
impl Drop for Port {
    fn drop(&mut self) {
        // The last reference belongs to a completed operation or the owner.
        drop(self.file.take());
        unsafe { CloseThreadpoolIo(self.io) };
    }
}

type Completion = io::Result<(Vec<u8>, usize)>;
#[repr(C)]
struct Operation {
    overlap: OVERLAPPED,
    data: Vec<u8>,
    reply: oneshot::Sender<Completion>,
    _owner: Arc<Port>,
}
unsafe extern "system" fn completed(
    _: PTP_CALLBACK_INSTANCE,
    _: *mut c_void,
    overlap: *mut c_void,
    error: u32,
    transferred: usize,
    _: PTP_IO,
) {
    // OVERLAPPED is the first member. A successfully submitted operation has
    // exactly one completion, even if the awaiting future has been dropped.
    let request = unsafe { Box::from_raw(overlap.cast::<Operation>()) };
    let result = match error {
        0 => Ok((request.data, transferred)),
        ERROR_HANDLE_EOF => Ok((request.data, 0)),
        n => Err(io::Error::from_raw_os_error(n as i32)),
    };
    // A resumed visitor may immediately rename or open an exclusive handle.
    drop(request._owner);
    let _ = request.reply.send(result);
}

impl Port {
    pub(super) fn open(source: &File, write: bool) -> io::Result<Arc<Self>> {
        let h = unsafe {
            ReOpenFile(
                source.as_raw_handle(),
                if write { GENERIC_WRITE } else { GENERIC_READ },
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_FLAG_OVERLAPPED,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Self::bind(unsafe { File::from_raw_handle(h) })
    }

    pub(super) fn handle(&self) -> &File {
        self.file.as_ref().expect("active completion handle")
    }

    #[cfg(debug_assertions)]
    pub(super) fn file(&self) -> &File {
        self.handle()
    }

    pub(super) fn bind(file: File) -> io::Result<Arc<Self>> {
        let h = file.as_raw_handle();
        let io = unsafe { CreateThreadpoolIo(h, Some(completed), ptr::null_mut(), ptr::null()) };
        if io == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            file: Some(file),
            io,
        }))
    }

    // Keep raw pointers entirely outside the Future. Once ReadFile/WriteFile
    // succeeds the completion owns the box and may have already freed it.
    fn submit(
        self: &Arc<Self>,
        at: u64,
        data: Vec<u8>,
        write: bool,
    ) -> io::Result<oneshot::Receiver<Completion>> {
        let len =
            u32::try_from(data.len()).map_err(|_| io::Error::other("oversized I/O request"))?;
        let (reply, rx) = oneshot::channel();
        let mut op = Box::new(Operation {
            overlap: unsafe { std::mem::zeroed() },
            data,
            reply,
            _owner: self.clone(),
        });
        op.overlap.Anonymous.Anonymous = windows_sys::Win32::System::IO::OVERLAPPED_0_0 {
            Offset: at as u32,
            OffsetHigh: (at >> 32) as u32,
        };
        let handle = self.file.as_ref().unwrap().as_raw_handle();
        let bytes = op.data.as_mut_ptr();
        let ptr = Box::into_raw(op);
        unsafe {
            // One start must match one callback, including successful calls
            // that complete synchronously on this overlapped handle. Only
            // immediate non-pending failure has no callback and needs a
            // balancing CancelThreadpoolIo; taking ptr back otherwise races
            // a callback that may already have freed it.
            StartThreadpoolIo(self.io);
            let submitted = if write {
                WriteFile(handle, bytes, len, ptr::null_mut(), ptr.cast())
            } else {
                ReadFile(handle, bytes, len, ptr::null_mut(), ptr.cast())
            };
            if submitted == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    CancelThreadpoolIo(self.io);
                    let request = Box::from_raw(ptr);
                    if !write && error.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
                        let _ = request.reply.send(Ok((request.data, 0)));
                    } else {
                        return Err(error);
                    }
                }
            }
        }
        Ok(rx)
    }

    pub(super) async fn perform(
        self: &Arc<Self>,
        at: u64,
        data: Vec<u8>,
        write: bool,
    ) -> Completion {
        // Cancellation drops only the receiver. The submitted Operation owns
        // the Vec and an Arc<Port> until its kernel completion, so cancellation
        // cannot free the buffer or close the bound handle early.
        self.submit(at, data, write)?
            .await
            .map_err(|_| io::Error::other("file completion lost"))?
    }
}
