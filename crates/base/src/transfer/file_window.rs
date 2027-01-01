//! Transport jobs own their inputs, the coordinator keeps the index and provider.
use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::{batch, task, wait};
use futures_util::{future::LocalBoxFuture, stream::FuturesUnordered, StreamExt};

pub const DEFAULT_FILE_PARALLELISM: usize = 4;
pub const MAX_FILE_PARALLELISM: usize = 8;

pub fn check_file_parallelism(limit: usize) -> Result<()> {
    ensure!(
        (1..=MAX_FILE_PARALLELISM).contains(&limit),
        "invalid file transfer parallelism"
    );
    Ok(())
}

/// Bounded, scoped counterpart of FileWindow for clients whose transport
/// borrows the open workspace. Only the owner may reserve or commit index rows.
#[derive(Default)]
#[doc(hidden)] pub struct FileBatches;

impl FileBatches {
    pub fn run<T: Send, R: Send>(
        &mut self,
        jobs: Vec<T>,
        run: impl Fn(T) -> Result<R> + Sync + Send,
    ) -> Result<Vec<Result<R>>> {
        let limit = super::limits::requested().unwrap_or_default().files;
        ensure!(jobs.len() <= limit, "file batch exceeds configured limit");
        let mut results = Vec::with_capacity(jobs.len());
        let mut jobs = jobs.into_iter();
        // Re-evaluate transient backoff between batches. Already admitted
        // jobs are not cancelled or restarted when the effective limit drops.
        while jobs.len() != 0 {
            let count = super::effective_files(limit).min(jobs.len());
            let outcomes = batch(jobs.by_ref().take(count).collect(), &run);
            if count > 1 {
                for error in outcomes.iter().filter_map(|r| r.as_ref().err()) {
                    super::backoff::observe(error, super::backoff::Axis::Files);
                }
            }
            results.extend(outcomes);
        }
        Ok(results)
    }
}

type Pending<K, T> = LocalBoxFuture<'static, (K, Result<T>)>;

/// All file futures and their I/O are joined before the index owner returns.
#[doc(hidden)] pub struct FileWindow<K, T> {
    limit: usize,
    active: Vec<K>,
    pending: FuturesUnordered<Pending<K, T>>,
}

impl<K: Clone + PartialEq + Send + 'static, T: Send + 'static> FileWindow<K, T> {
    pub fn new(limit: usize) -> Result<Self> {
        check_file_parallelism(limit)?;
        Ok(Self {
            limit,
            active: Vec::new(),
            pending: FuturesUnordered::new(),
        })
    }
    pub fn is_idle(&self) -> bool {
        self.active.is_empty()
    }
    /// Scheduler admission uses the effective (temporarily reduced) limit
    /// and provider-specific path/index independence, before reserving a key.
    pub fn accepts(&self, independent: impl Fn(&K) -> bool) -> bool {
        self.active.len() < super::effective_files(self.limit)
            && self.active.iter().all(independent)
    }
    pub fn submit(
        &mut self,
        key: K,
        run: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<()> {
        // Keep established requests moving while the owner confirms an
        // earlier result. The window already bounds these jobs, so no
        // additional visitor semaphore permit is needed.
        self.enqueue(key, move |key| {
            let job = super::dispatch::service(move || task(run));
            Box::pin(async move {
                let result = job
                    .await
                    .context("file transport task failed")
                    .and_then(|r| r);
                (key, result)
            })
        })
    }

    /// Owner-local platform actions (CFAPI) stay off the transport reactor.
    #[cfg(windows)]
    pub fn submit_local(
        &mut self,
        key: K,
        run: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<()> {
        self.enqueue(key, move |key| {
            task(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("file transfer coroutine panicked")));
                (key, result)
            })
        })
    }

    // Keep a separate hard configured-cap and duplicate-key guard here.
    // Temporary backoff may change after the owner has already admitted
    // an independent job; it governs later admission, not orphaning it.
    fn enqueue(&mut self, key: K, start: impl FnOnce(K) -> Pending<K, T>) -> Result<()> {
        ensure!(
            self.active.len() < self.limit && !self.active.contains(&key),
            "file window full or duplicate key"
        );
        self.active.push(key.clone());
        self.pending.push(start(key));
        Ok(())
    }

    pub fn receive(&mut self) -> Result<(K, Result<T>)> {
        let (key, outcome) = wait(self.pending.next()).context("empty file window")?;
        let slot = self
            .active
            .iter()
            .position(|k| k == &key)
            .context("unknown file transfer")?;
        // Only a failed concurrent attempt is a file-parallelism signal.
        // A serial transport error alone cannot establish pressure from
        // parallel file admission.
        if self.active.len() > 1 {
            if let Err(error) = &outcome {
                super::backoff::observe(error, super::backoff::Axis::Files);
            }
        }
        self.active.swap_remove(slot);
        Ok((key, outcome))
    }
}

impl<K, T> Drop for FileWindow<K, T> {
    fn drop(&mut self) {
        // The workspace may not start a new pass with requests still active.
        // Drain accepted work even during unwinding: dropping the visitor
        // does not prove remote cancellation. Outcomes discarded here are
        // not a success receipt; the owner is responsible for reconciliation.
        if !self.pending.is_empty() {
            wait(async { while self.pending.next().await.is_some() {} });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    #[test]
    fn transport_advances_while_owner_confirms_first_result() -> Result<()> {
        let listener = wait(async { TcpListener::bind(("127.0.0.1", 0)).await })?;
        let addr = listener.local_addr()?;
        let (connected, start) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        let (finished, mut drained) = oneshot::channel();
        let mut window = FileWindow::new(2)?;
        let budget = Duration::from_secs(5);
        window.submit(1, move || {
            wait(async { timeout(budget, start).await })??;
            Ok(())
        })?;
        window.submit(2, move || {
            wait(async {
                let mut socket = timeout(budget, TcpStream::connect(addr)).await??;
                connected.send(()).expect("first job is waiting");
                timeout(budget, resumed).await??;
                socket.write_all(b"request").await?;
                timeout(budget, socket.read_u8()).await??;
                finished.send(()).expect("owner is draining");
                Ok(())
            })
        })?;
        let (first, result) = window.receive()?;
        result?;
        assert_eq!(first, 1);
        assert!(!window.is_idle());
        // No receive() or drain here. A serial peer must be able to finish
        // this accepted socket before it can serve the owner's confirmation.
        wait(async {
            let (mut peer, _) = timeout(budget, listener.accept()).await??;
            resume.send(()).expect("second job is connected");
            let mut buf = [0; 7];
            timeout(budget, peer.read_exact(&mut buf)).await??;
            assert_eq!(&buf, b"request");
            peer.write_u8(1).await?;
            Ok::<_, anyhow::Error>(())
        })?;
        drop(window);
        drained.try_recv()?;
        Ok(())
    }
}
