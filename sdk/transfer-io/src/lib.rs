//! Shared transport I/O. Network jobs borrow the same reactor irrespective
//! of part count. Blocking Shell/UI work stays with the coordinator.
pub mod child;
pub mod connection_security;
pub mod http_security;
mod coop;
#[cfg(all(windows, any(target_arch = "aarch64", feature = "windows-fibers")))]
#[path = "fiber.rs"]
mod coroutine;
#[cfg(debug_assertions)]
pub mod fault;
pub mod file;
pub mod owned_final_stage;
pub mod http;
pub mod source;
use bytes::Bytes;
pub use coop::{batch, in_task, sleep, task, wait, wait_on, with_heartbeat, Pull, Push};
#[cfg(not(all(windows, any(target_arch = "aarch64", feature = "windows-fibers"))))]
use corosensei as coroutine;
use futures_util::{stream, Stream};
use std::future::Future;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::{Duration, Instant};
use tokio::{
    runtime::{Builder, Runtime},
    sync::Notify,
};

// Both memory-backed parts and held-file bodies offer at most one such
// chunk per poll. This is a body-poll/backpressure bound, not the part size,
// wire packet size, or a receiver acknowledgement.
const BODY_CHUNK_BYTES: usize = 64 * 1024;

pub fn runtime() -> std::io::Result<&'static Arc<Runtime>> {
    static IO: OnceLock<std::io::Result<Arc<Runtime>>> = OnceLock::new();
    IO.get_or_init(|| {
        Builder::new_multi_thread()
            .enable_all()
            .worker_threads(std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4)))
            // Tokio may use this slot for OS name resolution. Payload I/O
            // never runs on Tokio’s blocking pool.
            .max_blocking_threads(1)
            .thread_keep_alive(Duration::from_secs(60))
            .thread_name("cloudsync-io")
            .build()
            .map(Arc::new)
    })
    .as_ref()
    .map_err(|e| std::io::Error::new(e.kind(), "transfer runtime unavailable"))
}

pub fn dial(
    addr: &std::net::SocketAddr,
    budget: Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    use std::io;
    use tokio::net::TcpStream;
    wait(async { tokio::time::timeout(budget, TcpStream::connect(*addr)).await })
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP dial timed out"))?
}

/// A presentation hint only. Polling a body reports bytes offered to the
/// HTTP transport and never implies that the receiver accepted a part.
#[derive(Clone)]
pub struct PartProgress(Arc<Progress>);

struct Progress {
    highest: Vec<AtomicU64>,
    changed: Notify,
}

impl PartProgress {
    pub fn new(count: usize) -> Self {
        Self(Arc::new(Progress {
            highest: (0..count).map(|_| AtomicU64::new(0)).collect(),
            changed: Notify::new(),
        }))
    }

    /// Update an existing slot. The window owner fixes the slot count and
    /// keeps every index in that range; retry uses the same slot, not a new one.
    pub fn advance(&self, index: usize, pos: u64) {
        if self.0.highest[index].fetch_max(pos, Ordering::AcqRel) < pos {
            self.0.changed.notify_one();
        }
    }

    fn transferred(&self) -> u64 {
        self.0
            .highest
            .iter()
            .map(|p| p.load(Ordering::Acquire))
            .sum()
    }

    /// A fresh HTTP request may replay the same immutable rejected part.
    /// Count the high-water mark per slot to keep progress idempotent.
    pub fn body(
        &self,
        index: usize,
        data: Bytes,
    ) -> impl Stream<Item = std::io::Result<Bytes>> + Send + 'static {
        let state = self.clone();
        let len = data.len();
        let mut rest = data;
        stream::poll_fn(move |_| {
            if rest.is_empty() {
                return std::task::Poll::Ready(None);
            }
            let chunk = rest.split_to(rest.len().min(BODY_CHUNK_BYTES));
            state.advance(index, (len - rest.len()) as u64);
            std::task::Poll::Ready(Some(Ok(chunk)))
        })
    }

    /// Drive from the synchronous file job. A single permit coalesces events.
    /// Never invoke a Shell callback from inside hyper's body poll.
    pub async fn observe<T>(
        &self,
        future: impl Future<Output = T>,
        mut report: impl FnMut(u64),
    ) -> T {
        tokio::pin!(future);
        let mut last = 0;
        let interval = Duration::from_millis(150);
        let mut updated = Instant::now();
        let mut pending = false;
        loop {
            tokio::select! {
                output = &mut future => {
                    let now = self.transferred();
                    if now > last { report(now); }
                    return output;
                }
                _ = self.0.changed.notified() => {
                    if last != 0 && updated.elapsed() < interval {
                        pending = true;
                        continue;
                    }
                }
                // During an ACK wait there may be no next body poll. Deliver
                // the last real sample even when it arrived inside the gate.
                _ = async { tokio::time::sleep_until((updated + interval).into()).await }, if pending => {}
            }
            pending = false;
            let now = self.transferred();
            if now > last {
                report(now);
                updated = Instant::now();
                last = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[test]
    fn last_body_sample_reaches_shell_before_a_delayed_ack() {
        let meter = PartProgress::new(1);
        let observed = Notify::new();
        let mut values = Vec::new();
        runtime().unwrap().block_on(async {
            tokio::time::timeout(Duration::from_secs(3), meter.observe(
                async {
                    meter.advance(0, 1);
                    observed.notified().await;
                    meter.advance(0, 8);
                    // No new network activity until the observer sees 8.
                    observed.notified().await;
                },
                |done| { values.push(done); observed.notify_one(); },
            )).await.expect("sample was stranded behind the ACK");
        });
        assert_eq!(values, [1, 8]);
    }

    #[test]
    fn progress_before_ack_and_retry_does_not_double_count() {
        let meter = PartProgress::new(2);
        let mut observed = Vec::new();
        runtime().unwrap().block_on(meter.observe(
            async {
                let data = Bytes::from(vec![1; 256 * 1024]);
                let mut body = meter.body(0, data.clone());
                assert_eq!(body.next().await.unwrap().unwrap().len(), 65536);
                tokio::time::sleep(Duration::from_millis(5)).await;
                drop(body);
                assert_eq!(meter.body(0, data).count().await, 4);
                assert_eq!(meter.body(1, Bytes::from_static(b"end")).count().await, 1);
            },
            |done| observed.push(done),
        ));
        assert_eq!(observed, [65536, 262147]);
    }
}
