//! Tokio-uring requires a local executor. One shared ring drives all open
//! files regardless of file/part concurrency. It never runs blocking reads.
//! Kernel/sandbox refusal fails closed with the underlying OS error; it never
//! falls back to blocking threads.
use futures_util::{stream, StreamExt};
use std::{
    fs::File,
    io,
    sync::{Arc, OnceLock},
};
use tokio::sync::{mpsc, oneshot};

const QUEUE_LIMIT: usize = 128;
const MAX_OFFSET: u64 = i64::MAX as u64;

type Reply = io::Result<(Vec<u8>, usize)>;

struct Request {
    file: File,
    data: Vec<u8>,
    at: u64,
    write: bool,
    reply: oneshot::Sender<Reply>,
}

struct InitError {
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
    message: String,
}

impl InitError {
    fn from_io(err: io::Error) -> Self {
        Self {
            kind: err.kind(),
            raw_os_error: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    fn to_io(&self) -> io::Error {
        match self.raw_os_error {
            Some(code) => {
                io::Error::new(self.kind, format!("io_uring reactor unavailable (os error {code}): {}", self.message))
            }
            None => io::Error::new(self.kind, format!("io_uring reactor unavailable: {}", self.message)),
        }
    }
}

fn validate_range(at: u64, len: usize) -> io::Result<()> {
    // io_uring SQE len is u32 and tokio-uring 0.5 casts len with `as _`.
    if u32::try_from(len).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "io_uring request length exceeds u32::MAX",
        ));
    }
    // Linux positional offsets are signed off_t; u64::MAX (-1) selects the
    // current file cursor instead of an explicit offset.
    if at > MAX_OFFSET || at.checked_add(len as u64).is_none_or(|end| end > MAX_OFFSET) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "io_uring offset/length exceeds signed file offset range",
        ));
    }
    Ok(())
}

async fn run(mut requests: mpsc::Receiver<Request>) {
    // Bound live ring requests as well as queued submissions. A dropped
    // caller does not release a slot until its submitted kernel operation
    // completes; a request cancelled while still queued is skipped before
    // submitting an SQE.
    stream::poll_fn(|cx| requests.poll_recv(cx))
        .for_each_concurrent(QUEUE_LIMIT, |req| async move {
            if req.reply.is_closed() {
                return;
            }
            let count = req.data.len();
            if count == 0 {
                let _ = req.reply.send(Ok((req.data, 0)));
                return;
            }
            let file = tokio_uring::fs::File::from_std(req.file);
            let (res, data) = if req.write {
                let (res, data) = file.write_all_at(req.data, req.at).await;
                (res.map(|_| count), data)
            } else {
                file.read_at(req.data, req.at).await
            };
            // Close asynchronously on the ring so SharedFd::drop does not
            // invoke a synchronous close(2) on the reactor thread.
            let _ = file.close().await;
            let _ = req.reply.send(res.map(|n| (data, n)));
        })
        .await;
}

fn start_reactor() -> Result<mpsc::Sender<Request>, InitError> {
    let (tx, rx) = mpsc::channel(QUEUE_LIMIT);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    std::thread::Builder::new()
        .name("cloudsync-uring".into())
        .spawn(move || match tokio_uring::Runtime::new(&tokio_uring::builder()) {
            Ok(rt) => {
                let _ = ready_tx.send(Ok(()));
                rt.block_on(run(rx));
            }
            Err(err) => {
                let _ = ready_tx.send(Err(err));
            }
        })
        .map_err(InitError::from_io)?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(tx),
        Ok(Err(err)) => Err(InitError::from_io(err)),
        Err(_) => Err(InitError {
            kind: io::ErrorKind::Other,
            raw_os_error: None,
            message: "reactor thread exited before reporting initialization status".into(),
        }),
    }
}

pub(super) struct Port(File, mpsc::Sender<Request>);
impl Port {
    pub(super) fn open(file: &File, _: bool) -> io::Result<Arc<Self>> {
        static REACTOR: OnceLock<Result<mpsc::Sender<Request>, InitError>> = OnceLock::new();
        let tx = REACTOR
            .get_or_init(start_reactor)
            .as_ref()
            .map_err(InitError::to_io)?;
        Ok(Arc::new(Self(file.try_clone()?, tx.clone())))
    }

    #[cfg(debug_assertions)]
    pub(super) fn file(&self) -> &File {
        &self.0
    }

    pub(super) async fn perform(&self, at: u64, data: Vec<u8>, write: bool) -> Reply {
        validate_range(at, data.len())?;
        if data.is_empty() {
            return Ok((data, 0));
        }
        let (reply, rx) = oneshot::channel();
        self.1
            .send(Request {
                file: self.0.try_clone()?,
                data,
                at,
                write,
                reply,
            })
            .await
            .map_err(|_| io::Error::other("io_uring unavailable"))?;
        rx.await
            .map_err(|_| io::Error::other("file completion lost"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_range_rejects_negative_and_wrapping_offsets() {
        assert!(validate_range(0, 0).is_ok());
        assert!(validate_range(0, 4096).is_ok());
        assert!(validate_range(MAX_OFFSET - 4, 4).is_ok());
        assert_eq!(
            validate_range(u64::MAX, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_range(MAX_OFFSET + 1, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_range(MAX_OFFSET - 3, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn init_error_preserves_os_error_details() {
        let err = InitError::from_io(io::Error::from_raw_os_error(38));
        let rendered = err.to_io();
        assert!(rendered.to_string().contains("os error 38"));
        assert!(rendered.to_string().contains("io_uring reactor unavailable"));
    }

    #[test]
    fn uring_read_write_roundtrip_or_explicit_refusal() {
        let path = std::env::temp_dir().join(format!(
            "cloudsync-uring-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let port = match Port::open(&file, true) {
            Ok(port) => port,
            Err(err) => {
                let _ = std::fs::remove_file(&path);
                assert!(err.to_string().contains("io_uring reactor unavailable"));
                return;
            }
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async {
            let (_, wrote) = port.perform(0, b"hello uring".to_vec(), true).await?;
            assert_eq!(wrote, 11);
            let (read_buf, n) = port.perform(6, vec![0u8; 16], false).await?;
            assert_eq!(&read_buf[..n], b"uring");
            let (_, empty) = port.perform(0, Vec::new(), true).await?;
            assert_eq!(empty, 0);
            io::Result::Ok(())
        });
        let _ = std::fs::remove_file(&path);
        result.unwrap();
    }
}
