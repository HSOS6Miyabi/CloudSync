//! Structured, thread-local adapter for SDK callbacks with borrowed inputs.
//! Pending yields a coroutine stack, never a worker thread.
use crate::coroutine::{Coroutine, CoroutineResult, ScopedCoroutine, Yielder};
use futures_util::future::{join_all, LocalBoxFuture};
use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::ptr::NonNull;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

type Switch = Yielder<Waker, ()>;
type Frame = (NonNull<Switch>, Waker);
thread_local! {
    static CURRENT: Cell<Option<Frame>> = const { Cell::new(None) };
}
struct Restore(Option<Frame>);
impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.set(self.0.take());
    }
}
fn enter<T>(y: &Switch, w: Waker, run: impl FnOnce() -> T) -> T {
    CURRENT.set(Some((NonNull::from(y), w)));
    run()
}
fn step<T>(cx: &mut Context<'_>, resume: impl FnOnce(Waker) -> CoroutineResult<(), T>) -> Poll<T> {
    let _restore = Restore(CURRENT.take());
    match resume(cx.waker().clone()) {
        CoroutineResult::Yield(()) => Poll::Pending,
        CoroutineResult::Return(out) => Poll::Ready(out),
    }
}
// Dropping a suspended coroutine can run its destructors on that
// coroutine's stack without going through step(). Never expose a parent
// yielder there. Restore the caller only after the child has been destroyed.
struct Owned<C>(Option<C>);
impl<C> Drop for Owned<C> {
    fn drop(&mut self) {
        let _restore = Restore(CURRENT.take());
        drop(self.0.take());
    }
}
impl<C> Owned<C> {
    fn inner(&mut self) -> &mut C {
        self.0.as_mut().expect("live job")
    }
}

struct LeaveScope<'a>(&'a mut Option<Restore>);
impl Drop for LeaveScope<'_> {
    fn drop(&mut self) {
        *self.0 = Some(Restore(CURRENT.take()));
    }
}

pub fn in_task() -> bool {
    let slot = CURRENT.take();
    let active = slot.is_some();
    CURRENT.set(slot);
    active
}

/// Only the outer, synchronous application boundary enters the reactor.
/// An inner file, part or transport callback suspends on Pending.
pub fn wait<F: Future>(future: F) -> F::Output {
    let Some(frame) = CURRENT.take() else {
        // A provider future can call a synchronous reader or a progress
        // visitor which itself waits for I/O. Give it a stack before polling.
        return wait_on(
            super::runtime().expect("transfer reactor unavailable"),
            future,
        );
    };
    drive(future, frame)
}

fn drive<F: Future>(future: F, (y, mut wake): Frame) -> F::Output {
    let mut future = std::pin::pin!(future);
    loop {
        CURRENT.set(Some((y, wake.clone())));
        if let Poll::Ready(result) = future.as_mut().poll(&mut Context::from_waker(&wake)) {
            return result;
        }
        CURRENT.set(None);
        // SAFETY: the frame holds this coroutine's own Yielder. step restores
        // the parent TLS slot on every exit. Nothing is borrowed from the poll
        // context across suspension, and the coroutine is strictly local.
        wake = unsafe { y.as_ref().suspend(()) };
    }
}

/// A positional read/write has no visitor or progress callback. Avoid
/// allocating another coroutine stack per buffer in sequential CLI copies.
/// File operations inside a task always suspend their current stack.
///
/// Only for futures completed by the file backend. Its io_uring reactor and
/// the Windows completion port run on their own threads and never need the
/// caller, so parking is safe on any thread: a plain one, a worker of some
/// other Tokio runtime, or a worker of the transfer reactor itself. Sockets
/// and timers lack that property and must keep using `wait`, which refuses to
/// block a thread that already drives a runtime.
pub(super) fn wait_file<F: Future>(future: F) -> F::Output {
    if in_task() {
        return wait(future);
    }
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(std::sync::Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    // Inside a Tokio task the channel operations would spend that task's
    // cooperative budget. Once it is gone the wakeup is deferred until the
    // task yields, which cannot happen while this frame is parked.
    let mut future = std::pin::pin!(tokio::task::unconstrained(future));
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::park();
    }
}

/// Poll a provider future on the owning reactor. It may in turn invoke a
/// synchronous visitor (e.g. a positional file sink) which yields on I/O.
/// Install a scoped frame at the outer boundary to avoid nested block_on.
pub fn wait_on<F: Future>(rt: &tokio::runtime::Runtime, future: F) -> F::Output {
    if let Some(frame) = CURRENT.take() {
        return drive(future, frame);
    }
    // Corosensei limits its initial stack transfer to 1024 bytes. Provider
    // futures (notably pipe buffers) can be much larger. The scoped stack
    // borrows the pinned future and cannot outlive this call.
    let future = std::pin::pin!(future);
    ScopedCoroutine::new(move |y, w| drive(future, (NonNull::from(y), w)))
        .scope(|mut c| rt.block_on(poll_fn(move |cx| step(cx, |w| c.resume(w)))))
}

pub fn sleep(duration: std::time::Duration) {
    wait(async { tokio::time::sleep(duration).await });
}

/// Run one borrowed synchronous adapter, periodically visiting its owner
/// while it yields on I/O. No spawned task, concurrent callback or retained
/// pointer. A ready result (including an error) wins over a pending tick.
pub fn with_heartbeat<T>(
    period: std::time::Duration,
    run: impl FnOnce() -> T,
    mut tick: impl FnMut(),
) -> T {
    assert!(!period.is_zero());
    let mut parent = None;
    let run = Box::new(run);
    ScopedCoroutine::new(move |y, w| enter(y, w, run)).scope(|mut c| {
        let _leave = LeaveScope(&mut parent);
        wait(async {
            let mut work = std::pin::pin!(poll_fn(|cx| step(cx, |w| c.resume(w))));
            loop {
                tokio::select! {
                    biased;
                    result = &mut work => return result,
                    _ = tokio::time::sleep(period) => tick(),
                }
            }
        })
    })
}

/// Convert an owned SDK job to a non-migrating Tokio-compatible future.
pub fn task<T: 'static>(run: impl FnOnce() -> T + 'static) -> LocalBoxFuture<'static, T> {
    // Transfer just a pointer even for a closure owning a large request.
    let run = Box::new(run);
    let mut c = Owned(Some(Coroutine::new(move |y, w| enter(y, w, run))));
    Box::pin(poll_fn(move |cx| step(cx, |w| c.inner().resume(w))))
}

/// Lets a job that pushes its output be read as a stream, without a thread:
/// the reader runs the job up to its next item. The job may wait for files
/// only (see `wait_file`) and starts with the first `next`.
pub struct Pull<T>(Job<T>);
type Work<T> = Box<dyn FnOnce(&Push<T>) + Send>;
enum Job<T> {
    Ready(Work<T>),
    Running(Running<T>),
    Done,
}
struct Running<T> {
    owner: std::thread::ThreadId,
    task: LocalBoxFuture<'static, ()>,
    item: Rc<Cell<Option<T>>>,
}
// SAFETY: a running job has a stack that must stay on its first thread. `next`
// refuses any other thread and `drop` leaks it there, so no other thread ever
// touches `task` or `item`. Before that, the work itself is Send.
unsafe impl<T: Send> Send for Running<T> {}

pub struct Push<T>(Rc<Cell<Option<T>>>);
impl<T> Push<T> {
    /// Hand over one item and continue once the reader wants the next.
    pub fn send(&self, item: T) {
        self.0.set(Some(item));
        wait(poll_fn(|_| {
            let item = self.0.take();
            let taken = item.is_none();
            self.0.set(item);
            if taken { Poll::Ready(()) } else { Poll::Pending }
        }));
    }
}

impl<T: Send + 'static> Pull<T> {
    pub fn new(work: impl FnOnce(&Push<T>) + Send + 'static) -> Self {
        Self(Job::Ready(Box::new(work)))
    }

    /// The next item, or `None` after the job returned.
    pub fn next(&mut self) -> std::io::Result<Option<T>> {
        let here = std::thread::current().id();
        let mut running = match std::mem::replace(&mut self.0, Job::Done) {
            Job::Done => return Ok(None),
            Job::Ready(work) => {
                let item = Rc::new(Cell::new(None));
                let push = Push(item.clone());
                Running { owner: here, task: task(move || work(&push)), item }
            }
            Job::Running(running) => running,
        };
        if running.owner != here {
            self.0 = Job::Running(running);
            return Err(std::io::Error::other("a started job must be read on one thread"));
        }
        let (item, done) = wait_file(poll_fn(|cx| {
            let done = running.task.as_mut().poll(cx).is_ready();
            let item = running.item.take();
            if done || item.is_some() { Poll::Ready((item, done)) } else { Poll::Pending }
        }));
        if !done {
            self.0 = Job::Running(running);
        }
        Ok(item)
    }
}

impl<T> Drop for Pull<T> {
    fn drop(&mut self) {
        if let Job::Running(running) = std::mem::replace(&mut self.0, Job::Done) {
            if running.owner != std::thread::current().id() {
                std::mem::forget(running);
            }
        }
    }
}

/// The lexical scopes guarantee that no borrowed request or callback can
/// survive its owner's stack, including during unwind. A window is bounded.
pub fn batch<T, R>(jobs: Vec<T>, run: impl Fn(T) -> R) -> Vec<R> {
    assert!(jobs.len() <= 32, "unbounded transfer job group");
    if jobs.len() < 2 {
        return jobs.into_iter().map(run).collect();
    }
    group(jobs.into_iter(), &run, Vec::new())
}

fn group<'a, T, R>(
    mut jobs: std::vec::IntoIter<T>,
    run: &impl Fn(T) -> R,
    tasks: Vec<LocalBoxFuture<'a, R>>,
) -> Vec<R> {
    let Some(job) = jobs.next() else {
        return wait(join_all(tasks));
    };
    let mut parent = None;
    let job = Box::new(job);
    ScopedCoroutine::new(move |y, w| enter(y, w, || run(*job))).scope(|mut c| {
        // The scoped coroutine is destroyed after this closure exits.
        let _leave = LeaveScope(&mut parent);
        let mut all: Vec<LocalBoxFuture<'_, R>> = tasks;
        all.push(Box::pin(poll_fn(move |cx| step(cx, |w| c.resume(w)))));
        group(jobs, run, all)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_heartbeat_yields_without_reentering_or_outliving_the_owner() {
        use std::time::Duration;
        let visits = Cell::new(0);
        let notified = tokio::sync::Notify::new();
        wait(task(move || {
            let value = with_heartbeat(
                Duration::from_millis(2),
                || {
                    wait(notified.notified());
                    42
                },
                || {
                    visits.set(visits.get() + 1);
                    notified.notify_one();
                },
            );
            assert_eq!(value, 42);
            sleep(Duration::from_millis(5));
            assert_eq!(visits.get(), 1);
            assert!(in_task());
        }));
    }

    #[test]
    fn nested_128_jobs_overlap_on_one_owner_without_blocking_workers() {
        let here = std::thread::current().id();
        let gate = tokio::sync::Barrier::new(128);
        let live = Rc::new(Cell::new(0));
        let outcomes = batch((0..8).collect(), |i| {
            batch((0..16).collect(), |j| {
                assert_eq!(here, std::thread::current().id());
                live.set(live.get() + 1);
                wait(async {
                    tokio::time::timeout(std::time::Duration::from_secs(10), gate.wait()).await
                })
                .unwrap();
                assert_eq!(live.get(), 128);
                assert_eq!(here, std::thread::current().id());
                i * 16 + j
            })
        });
        assert_eq!(outcomes.concat(), (0..128).collect::<Vec<_>>());
        assert!(!in_task());
    }

    #[test]
    fn large_visitors_and_buffers_do_not_transfer_inline_to_a_new_stack() {
        let bytes = [7u8; 8192];
        let first = wait(async move {
            tokio::task::yield_now().await;
            std::hint::black_box(bytes)[0]
        });
        let second = wait(task(move || {
            wait(tokio::task::yield_now());
            std::hint::black_box(bytes)[1]
        }));
        let group = batch(vec![bytes, bytes], |item| {
            wait(tokio::task::yield_now());
            std::hint::black_box(item)[2]
        });
        assert_eq!((first, second, group), (7, 7, vec![7, 7]));
    }

    #[test]
    fn outer_wait_can_reenter_from_a_synchronous_visitor() {
        assert!(!in_task());
        let result = wait(async {
            tokio::task::yield_now().await;
            wait(async {
                tokio::task::yield_now().await;
                wait_file(async { 17 })
            })
        });
        assert_eq!(result, 17);
        assert!(!in_task());
    }

    // Synchronous public APIs (Server::open, workspace scans) read files and
    // may be called by an embedder from its own async code.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn synchronous_file_io_completes_on_threads_that_already_drive_a_runtime() {
        use std::io::{Read, Write};
        use std::time::Duration;
        // Far more operations than Tokio's 128 per-poll budget, in one poll.
        const OPS: usize = 400;
        fn round_trip(label: &str) {
            let path = std::env::temp_dir()
                .join(format!("transfer-io-nested-{label}-{}", std::process::id()));
            let file = std::fs::File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let mut writer = crate::file::Writer::new(&file, 0).unwrap();
            for i in 0..OPS {
                writer.write_all(&(i as u32).to_le_bytes()).unwrap();
            }
            let mut reader = crate::file::Reader::new(&file, 0).unwrap();
            for i in 0..OPS {
                let mut word = [0; 4];
                reader.read_exact(&mut word).unwrap();
                assert_eq!(u32::from_le_bytes(word), i as u32);
            }
            drop((reader, writer, file));
            std::fs::remove_file(path).unwrap();
        }
        // A lost wakeup would hang, so observe completion from outside.
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async { round_trip("current") });
            // Occupy every transfer worker at once: nobody is left to help.
            let rt = crate::runtime().unwrap();
            let workers = rt.metrics().num_workers();
            let gate = std::sync::Arc::new(std::sync::Barrier::new(workers));
            let jobs: Vec<_> = (0..workers)
                .map(|i| {
                    let gate = gate.clone();
                    rt.spawn(async move {
                        gate.wait();
                        round_trip(&format!("worker{i}"));
                    })
                })
                .collect();
            for job in jobs {
                rt.block_on(job).unwrap();
            }
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(60))
            .expect("nested file I/O stalled or panicked");
    }

    #[test]
    fn nested_provider_callback_can_suspend_without_reentering_reactor() {
        let rt = crate::runtime().unwrap();
        let mut out = Vec::new();
        wait_on(rt, async {
            tokio::task::yield_now().await;
            wait_on(rt, async {
                tokio::task::yield_now().await;
                out.push(1);
            });
            wait(tokio::task::yield_now());
            out.push(2);
        });
        assert_eq!(out, [1, 2]);
        assert!(!in_task());
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn pulled_job_runs_on_demand_waits_for_files_and_stays_on_its_thread() {
        use std::io::{Read, Write};
        use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};
        struct Count(Arc<AtomicUsize>);
        impl Drop for Count {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let path = std::env::temp_dir().join(format!("transfer-io-pull-{}", std::process::id()));
        std::fs::File::create(&path).unwrap().write_all(&[7; 64]).unwrap();
        let (steps, dropped) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let job = || {
            let (steps, guard, path) = (steps.clone(), Count(dropped.clone()), path.clone());
            Pull::new(move |push: &Push<u8>| {
                let _guard = guard;
                let mut file = crate::file::Reader::new(&std::fs::File::open(path).unwrap(), 0).unwrap();
                for _ in 0..3 {
                    let mut byte = [0];
                    file.read_exact(&mut byte).unwrap();
                    steps.fetch_add(1, Ordering::SeqCst);
                    push.send(byte[0]);
                }
            })
        };
        let mut all = job();
        assert_eq!(steps.load(Ordering::SeqCst), 0);
        assert_eq!(all.next().unwrap(), Some(7));
        assert_eq!(steps.load(Ordering::SeqCst), 1);
        // Also from inside another job, and on a runtime's own thread.
        wait(async { assert_eq!(all.next().unwrap(), Some(7)) });
        assert_eq!(all.next().unwrap(), Some(7));
        assert_eq!((all.next().unwrap(), all.next().unwrap()), (None, None));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        let mut cancelled = job();
        cancelled.next().unwrap();
        let mut cancelled = std::thread::spawn(move || {
            assert!(cancelled.next().is_err());
            cancelled
        })
        .join()
        .unwrap();
        assert_eq!(cancelled.next().unwrap(), Some(7));
        drop(cancelled);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cancelled_child_does_not_see_parent_yielder() {
        struct Probe(Rc<Cell<Option<bool>>>);
        impl Drop for Probe {
            fn drop(&mut self) {
                self.0.set(Some(in_task()));
            }
        }
        wait(task(|| {
            let seen = Rc::new(Cell::new(None));
            let child = seen.clone();
            let mut pending = task(move || {
                let _probe = Probe(child);
                wait(std::future::pending::<()>());
            });
            wait(poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }));
            drop(pending);
            assert_eq!(seen.get(), Some(false));
            assert!(in_task());
            wait(tokio::task::yield_now());
        }));
        assert!(!in_task());
    }

    #[test]
    fn unwind_restores_parent_and_cancels_borrowed_job() {
        let result = std::panic::catch_unwind(|| {
            batch(vec![false, true], |fail| {
                if fail {
                    panic!("failed request");
                }
                wait(std::future::pending::<()>())
            });
        });
        assert!(result.is_err());
        assert!(!in_task());
        assert_eq!(
            wait(task(|| {
                wait(tokio::task::yield_now());
                9
            })),
            9
        );
    }
}
