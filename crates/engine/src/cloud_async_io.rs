//! Native CF callbacks lend their argument memory only for the callback.
//! Native code copies a request and takes a connection lease before enqueue.
//! A local Tokio event loop multiplexes CF requests on the shared reactor.
//! No per-file thread, blocking network call, or queue wait on the CF thread.
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{ffi::c_void, sync::OnceLock};
use tokio::sync::mpsc;
pub(super) type Run = extern "C" fn(*mut c_void, i32);
pub(super) type Submit = extern "C" fn(Run, *mut c_void);

struct Work(Run, usize);
impl Work {
    fn execute(mut self) {
        let item = std::mem::take(&mut self.1);
        (self.0)(item as *mut c_void, 0);
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        // Queue rejection, receiver shutdown and unpolled jobs all return
        // the native request and release its connection lease exactly once.
        if self.1 != 0 {
            (self.0)(self.1 as *mut c_void, 1);
        }
    }
}
static QUEUE: OnceLock<Option<mpsc::Sender<Work>>> = OnceLock::new();

fn start() -> Option<mpsc::Sender<Work>> {
    let (tx, mut rx) = mpsc::channel::<Work>(128);
    // Both the CF loop and request stacks stay local to the shared owner.
    // A network or disk wait yields to the other requests.
    drop(cloudsync_base::transfer::dispatch::service(move || async move {
        let mut active = FuturesUnordered::new();
        loop {
            let limit = cloudsync_base::transfer::limits().files;
            tokio::select! {
                Some(_) = active.next(), if !active.is_empty() => {}
                Some(work) = rx.recv(), if active.len()<limit => {
                    active.push(cloudsync_transfer_io::task(move|| work.execute()));
                }
                else => break,
            }
        }
    }));
    Some(tx)
}

pub(super) extern "C" fn submit(run: Run, item: *mut c_void) {
    if item.is_null() {
        return;
    }
    let work = Work(run, item as usize);
    let _ = std::panic::catch_unwind(move || {
        if let Some(tx) = QUEUE.get_or_init(start).as_ref() {
            let _ = tx.try_send(work);
        }
    });
}

type CacheDone = extern "C" fn(*mut c_void, i32);
type Reply = tokio::sync::oneshot::Sender<i32>;

extern "C" {
    fn cs_cache_async(
        path: *const u16,
        identity: *const u8,
        len: u32,
        mode: i32,
        complete: CacheDone,
        user: *mut c_void,
    ) -> i32;
}
extern "C" fn complete(user: *mut c_void, status: i32) {
    // Pending transfers alone own the sender, and complete exactly once.
    let sender = unsafe { Box::from_raw(user.cast::<Reply>()) };
    let _ = sender.send(status);
}

#[repr(i32)]
pub(super) enum CacheMode {
    Pin = 0,
    Release = 1,
    Hydrate = 2,
    StillPinned = 3,
}

/// Drop metadata handles before a payload transfer and revalidate identity.
pub(super) fn apply_policy(
    path: &std::path::Path,
    identity: &[u8],
    action: i32,
) -> anyhow::Result<i32> {
    let metadata = || {
        super::hr(unsafe {
            super::cs_cache_policy(
                super::wide(path).as_ptr(),
                identity.as_ptr(),
                identity.len() as u32,
                action,
            )
        })
    };
    match metadata()? {
        3 => change(path, identity, CacheMode::StillPinned),
        4 => {
            anyhow::ensure!(
                change(path, identity, CacheMode::Hydrate)? == 0,
                "placeholder changed before exclusion"
            );
            let status = metadata()?;
            anyhow::ensure!(status < 3, "file availability changed during exclusion");
            Ok(status)
        }
        status => Ok(status),
    }
}

pub(super) fn finish_replace(
    path: &std::path::Path,
    identity: &[u8],
    status: i32,
) -> anyhow::Result<i32> {
    if super::hr(status)? != 3 {
        return Ok(status);
    }
    change(path, identity, CacheMode::StillPinned)
}

#[doc(hidden)] pub fn change(
    path: &std::path::Path,
    identity: &[u8],
    mode: CacheMode,
) -> anyhow::Result<i32> {
    let (tx, rx) = tokio::sync::oneshot::channel::<i32>();
    let user = Box::into_raw(Box::new(tx));
    let status = unsafe {
        cs_cache_async(
            super::wide(path).as_ptr(),
            identity.as_ptr(),
            identity.len() as u32,
            mode as i32,
            complete,
            user.cast(),
        )
    };
    // Return value 2 means native code owns the completion, including when the
    // operation happened to finish before the submission returned.
    let result = if status == 2 {
        cloudsync_transfer_io::wait(rx)?
    } else {
        drop(unsafe { Box::from_raw(user) });
        status
    };
    super::hr(result)
}
