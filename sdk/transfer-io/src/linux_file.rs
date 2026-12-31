//! Tokio-uring requires a local executor. One shared ring drives all open
//! files regardless of file/part concurrency. It never runs blocking reads.
use futures_util::{stream, StreamExt};
use std::{
    fs::File,
    io,
    sync::{Arc, OnceLock},
};
use tokio::sync::{mpsc, oneshot};
type Reply = io::Result<(Vec<u8>, usize)>;
struct Request {
    file: File,
    data: Vec<u8>,
    at: u64,
    write: bool,
    reply: oneshot::Sender<Reply>,
}

async fn run(mut requests: mpsc::Receiver<Request>) {
    // Bound live ring requests as well as queued submissions. A dropped
    // caller does not release a slot until its kernel operation completes.
    stream::poll_fn(|cx| requests.poll_recv(cx))
        .for_each_concurrent(128, |req| async move {
            let file = tokio_uring::fs::File::from_std(req.file);
            let count = req.data.len();
            let (res, data) = if req.write {
                let (res, data) = file.write_all_at(req.data, req.at).await;
                (res.map(|_| count), data)
            } else {
                file.read_at(req.data, req.at).await
            };
            let _ = req.reply.send(res.map(|n| (data, n)));
        })
        .await;
}

pub(super) struct Port(File, mpsc::Sender<Request>);
impl Port {
    pub(super) fn open(file: &File, _: bool) -> io::Result<Arc<Self>> {
        static REACTOR: OnceLock<io::Result<mpsc::Sender<Request>>> = OnceLock::new();
        let tx = REACTOR
            .get_or_init(|| {
                let (tx, rx) = mpsc::channel(128);
                std::thread::Builder::new()
                    .name("cloudsync-uring".into())
                    .spawn(move || {
                        if let Ok(rt) = tokio_uring::Runtime::new(&tokio_uring::builder()) {
                            rt.block_on(run(rx));
                        }
                    })?;
                Ok(tx)
            })
            .as_ref()
            .map_err(|e| io::Error::new(e.kind(), "file reactor unavailable"))?;
        Ok(Arc::new(Self(file.try_clone()?, tx.clone())))
    }

    pub(super) async fn perform(&self, at: u64, data: Vec<u8>, write: bool) -> Reply {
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
