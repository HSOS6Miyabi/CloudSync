//! Bridge a synchronous SDK visitor to an async HTTP handler. Poll all
//! !Send visitor stacks on one Tokio local executor, independent of request
//! count. A job with an owned commit lease survives a disconnected caller.
use std::sync::OnceLock;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::task::LocalPoolHandle;

fn owner() -> &'static LocalPoolHandle {
    static OWNER: OnceLock<LocalPoolHandle> = OnceLock::new();
    OWNER.get_or_init(|| LocalPoolHandle::new(1))
}

/// One long-lived control loop per service, never one per transfer. Parking
/// an idle loop must not reserve an ordinary request slot.
#[doc(hidden)] pub fn service<F, T>(
    start: impl FnOnce() -> F + Send + 'static,
) -> tokio::task::JoinHandle<T>
where
    F: std::future::Future<Output = T> + 'static,
    T: Send + 'static,
{
    owner().spawn_pinned(start)
}

#[doc(hidden)] pub fn spawn<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    static SLOTS: Semaphore = Semaphore::const_new(32);
    owner().spawn_pinned(move || async move {
        let _slot = SLOTS.acquire().await.expect("static I/O admission");
        cloudsync_transfer_io::task(job).await
    })
}

/// Service index visitors use a shared SQLite connection. Acquire admission
/// before entering the visitor, never park a reactor on another visitor's lock.
#[doc(hidden)] pub fn indexed<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    static INDEX: Mutex<()> = Mutex::const_new(());
    owner().spawn_pinned(move || async move {
        let _slot = INDEX.lock().await;
        cloudsync_transfer_io::task(job).await
    })
}

#[doc(hidden)] pub struct Input<R>(pub R);
impl<R: tokio::io::AsyncRead + Unpin> std::io::Read for Input<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        cloudsync_transfer_io::wait(self.0.read(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn service_jobs_share_one_reactor_and_release_ownership_on_disconnect() {
        let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let jobs = (0..8)
            .map(|_| {
                let gate = gate.clone();
                spawn(move || {
                    cloudsync_transfer_io::wait(gate.wait());
                    std::thread::current().id()
                })
            })
            .collect::<Vec<_>>();
        let outcomes = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            futures_util::future::join_all(jobs),
        )
        .await
        .unwrap();
        let ids = outcomes.into_iter().map(Result::unwrap).collect::<Vec<_>>();
        assert!(ids.iter().all(|id| id == &ids[0]));
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(indexed(move || {
            cloudsync_transfer_io::wait(tokio::task::yield_now());
            tx.send(()).unwrap();
        }));
        tokio::time::timeout(std::time::Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
    }
}
