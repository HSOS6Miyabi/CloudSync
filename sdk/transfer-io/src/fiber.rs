//! The subset of `corosensei` used by `coop`, on Win32 fibers. Corosensei has
//! no ARM64 Windows port. The OS switches the TEB stack bounds, guard pages,
//! FLS and unwind state that a hand-written switch would have to reproduce.
//!
//! A coroutine is `!Send`: it is created, resumed and dropped on one thread.
//! Panics never cross a switch. They are caught on the fiber and rethrown by
//! the resumer.
use std::any::Any;
use std::cell::Cell;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::ptr::{self, NonNull};
use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiberEx, CreateFiberEx, DeleteFiber, IsThreadAFiber,
    SwitchToFiber,
};

// Same usable size as corosensei's DefaultStack, plus room for guard pages.
// Only the commit size is charged up front; the OS grows it on demand.
const STACK_RESERVE: usize = 1024 * 1024 + 64 * 1024;
const STACK_COMMIT: usize = 16 * 1024;
const FIBER_FLAG_FLOAT_SWITCH: u32 = 1;

pub(super) enum CoroutineResult<Y, R> {
    Yield(Y),
    Return(R),
}

enum Signal<I> {
    Resume(I),
    Unwind,
}

/// Panic payload that unwinds a cancelled coroutine, tagged with its frame so
/// that a nested coroutine's payload is never mistaken for this one.
struct ForcedUnwind(usize);

pub(super) struct Yielder<I, Y> {
    // Refreshed on every resume. The host may be a different fiber each time,
    // including a new one for the same thread.
    parent: Cell<*mut c_void>,
    input: Cell<Option<Signal<I>>>,
    yielded: Cell<Option<Y>>,
}

impl<I, Y> Yielder<I, Y> {
    pub(super) fn suspend(&self, value: Y) -> I {
        self.yielded.set(Some(value));
        // SAFETY: this runs on the coroutine's own fiber, whose resumer is
        // parked in `switch` and published itself as the parent.
        unsafe { SwitchToFiber(self.parent.get()) };
        match self.input.take().expect("coroutine resumed without input") {
            Signal::Resume(input) => input,
            Signal::Unwind => panic::resume_unwind(Box::new(ForcedUnwind(self.id()))),
        }
    }

    fn id(&self) -> usize {
        ptr::from_ref(self) as usize
    }
}

type Body<'a, I, Y, R> = Box<dyn FnOnce(&Yielder<I, Y>, I) -> R + 'a>;

/// Shared by both sides of the switch. Heap-pinned and only accessed through
/// shared references, so neither stack ever holds an exclusive borrow.
struct Frame<'a, I, Y, R> {
    link: Yielder<I, Y>,
    body: Cell<Option<Body<'a, I, Y, R>>>,
    returned: Cell<Option<std::thread::Result<R>>>,
}

impl<I, Y, R> Frame<'_, I, Y, R> {
    fn run(&self) {
        let (Some(body), Some(Signal::Resume(input))) = (self.body.take(), self.link.input.take())
        else {
            unreachable!("coroutine started without a body and input");
        };
        let result = panic::catch_unwind(AssertUnwindSafe(|| body(&self.link, input)));
        self.returned.set(Some(result));
    }
}

unsafe extern "system" fn entry<I, Y, R>(frame: *mut c_void) {
    // SAFETY: Coroutine owns the frame until after this fiber is deleted.
    let frame = unsafe { &*frame.cast::<Frame<'_, I, Y, R>>() };
    frame.run();
    // Nothing on this stack owns a resource any more, so deleting the parked
    // fiber leaks nothing.
    unsafe { SwitchToFiber(frame.link.parent.get()) };
    // Returning from a fiber procedure would silently exit the host thread.
    std::process::abort();
}

/// The fiber performing a resume. An ordinary thread is converted only for
/// the duration of the switch, so callers never observe a changed thread.
struct Host {
    fiber: *mut c_void,
    converted: bool,
}

struct ThreadExit;
impl Drop for ThreadExit {
    fn drop(&mut self) {}
}
thread_local! {
    static THREAD_EXIT: ThreadExit = const { ThreadExit };
}

impl Host {
    fn enter() -> Self {
        // SAFETY: no preconditions; the result selects who owns the state.
        if unsafe { IsThreadAFiber() } != 0 {
            return Self {
                fiber: current_fiber(),
                converted: false,
            };
        }
        // std arms its thread-exit hook on the first destructor registered by
        // a thread, and skips it (leaking all of them) when that happens on a
        // fiber. Register one while this is still an ordinary thread.
        let _ = THREAD_EXIT.try_with(|_| ());
        // SAFETY: this thread is not a fiber.
        let fiber = unsafe { ConvertThreadToFiberEx(ptr::null(), FIBER_FLAG_FLOAT_SWITCH) };
        if fiber.is_null() {
            panic!(
                "failed to host a coroutine: {}",
                std::io::Error::last_os_error()
            );
        }
        Self {
            fiber,
            converted: true,
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if self.converted {
            // SAFETY: control is back on the fiber converted by `enter`.
            let ok = unsafe { ConvertFiberToThread() };
            debug_assert_ne!(ok, 0);
        }
    }
}

/// `GetCurrentFiber` is a header-only intrinsic that reads `NT_TIB.FiberData`.
/// The value is a fiber address only when `IsThreadAFiber` is true.
fn current_fiber() -> *mut c_void {
    let fiber;
    // SAFETY: reads a fixed field of the current thread's own TEB.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("ldr {}, [x18, #0x20]", out(reg) fiber,
            options(nostack, preserves_flags, readonly));
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("mov {}, gs:[0x20]", out(reg) fiber,
            options(nostack, preserves_flags, readonly));
    }
    fiber
}

pub(super) struct Coroutine<'a, I, Y, R> {
    fiber: *mut c_void,
    // The raw pointer also makes this type !Send.
    frame: NonNull<Frame<'a, I, Y, R>>,
    started: bool,
    finished: bool,
}

impl<I, Y, R> Coroutine<'static, I, Y, R> {
    pub(super) fn new(body: impl FnOnce(&Yielder<I, Y>, I) -> R + 'static) -> Self {
        Self::create(Box::new(body))
    }
}

impl<'a, I, Y, R> Coroutine<'a, I, Y, R> {
    fn create(body: Body<'a, I, Y, R>) -> Self {
        let frame = Box::into_raw(Box::new(Frame {
            link: Yielder {
                parent: Cell::new(ptr::null_mut()),
                input: Cell::new(None),
                yielded: Cell::new(None),
            },
            body: Cell::new(Some(body)),
            returned: Cell::new(None),
        }));
        // SAFETY: entry has the same type parameters as the frame it receives
        // and does not touch it before the first switch.
        let fiber = unsafe {
            CreateFiberEx(
                STACK_COMMIT,
                STACK_RESERVE,
                FIBER_FLAG_FLOAT_SWITCH,
                Some(entry::<I, Y, R>),
                frame.cast(),
            )
        };
        if fiber.is_null() {
            let error = std::io::Error::last_os_error();
            // SAFETY: no fiber received the frame.
            drop(unsafe { Box::from_raw(frame) });
            panic!("failed to allocate stack: {error}");
        }
        Self {
            fiber,
            frame: NonNull::new(frame).expect("boxed frame"),
            started: false,
            finished: false,
        }
    }

    pub(super) fn resume(&mut self, input: I) -> CoroutineResult<Y, R> {
        match self.switch(Signal::Resume(input)) {
            CoroutineResult::Yield(value) => CoroutineResult::Yield(value),
            CoroutineResult::Return(Ok(value)) => CoroutineResult::Return(value),
            CoroutineResult::Return(Err(payload)) => panic::resume_unwind(payload),
        }
    }

    fn switch(&mut self, signal: Signal<I>) -> CoroutineResult<Y, std::thread::Result<R>> {
        assert!(!self.finished, "attempt to resume a completed coroutine");
        // SAFETY: the frame lives until drop and is only borrowed shared.
        let frame = unsafe { self.frame.as_ref() };
        let host = Host::enter();
        frame.link.parent.set(host.fiber);
        frame.link.input.set(Some(signal));
        self.started = true;
        // SAFETY: the fiber is suspended (not finished, and `&mut self` rules
        // out a running one) and belongs to this thread because Self: !Send.
        unsafe { SwitchToFiber(self.fiber) };
        drop(host);
        match frame.returned.take() {
            Some(result) => {
                self.finished = true;
                CoroutineResult::Return(result)
            }
            None => CoroutineResult::Yield(
                frame.link.yielded.take().expect("coroutine parked silently"),
            ),
        }
    }

    /// Run the destructors of a suspended body on its own stack. They may
    /// suspend again, which restarts the unwind, as in corosensei.
    fn cancel(&mut self) {
        while self.started && !self.finished {
            if let CoroutineResult::Return(Err(payload)) = self.switch(Signal::Unwind) {
                // SAFETY: as in `switch`.
                let id = unsafe { self.frame.as_ref() }.link.id();
                if !is_forced(&*payload, id) {
                    panic::resume_unwind(payload);
                }
            }
        }
    }
}

fn is_forced(payload: &(dyn Any + Send), id: usize) -> bool {
    payload
        .downcast_ref::<ForcedUnwind>()
        .is_some_and(|forced| forced.0 == id)
}

impl<I, Y, R> Drop for Coroutine<'_, I, Y, R> {
    fn drop(&mut self) {
        struct AbortOnUnwind;
        impl Drop for AbortOnUnwind {
            fn drop(&mut self) {
                // Panicking while unwinding aborts the process. Continuing
                // would free a stack that still owns borrowed state.
                panic!("cannot propagate a panic out of a cancelled coroutine");
            }
        }
        let guard = AbortOnUnwind;
        self.cancel();
        // SAFETY: the fiber never started or is parked in `entry`, and is not
        // the current one. Its frame is released after the last access.
        unsafe {
            DeleteFiber(self.fiber);
            drop(Box::from_raw(self.frame.as_ptr()));
        }
        std::mem::forget(guard);
    }
}

/// A coroutine with borrowed state. Only a reference escapes into the scope,
/// so it cannot be leaked before its destructors have run.
pub(super) struct ScopedCoroutine<'a, I, Y, R>(Coroutine<'a, I, Y, R>);
pub(super) struct ScopedCoroutineRef<'s, 'a, I, Y, R>(&'s mut Coroutine<'a, I, Y, R>);

impl<'a, I, Y, R> ScopedCoroutine<'a, I, Y, R> {
    pub(super) fn new(body: impl FnOnce(&Yielder<I, Y>, I) -> R + 'a) -> Self {
        Self(Coroutine::create(Box::new(body)))
    }

    pub(super) fn scope<T>(
        mut self,
        run: impl FnOnce(ScopedCoroutineRef<'_, 'a, I, Y, R>) -> T,
    ) -> T {
        run(ScopedCoroutineRef(&mut self.0))
    }
}

impl<I, Y, R> ScopedCoroutineRef<'_, '_, I, Y, R> {
    pub(super) fn resume(&mut self, input: I) -> CoroutineResult<Y, R> {
        self.0.resume(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn is_fiber() -> bool {
        unsafe { IsThreadAFiber() != 0 }
    }

    #[test]
    fn cancelling_runs_destructors_that_suspend_again_and_restores_the_thread() {
        struct Note<'a>(&'a Yielder<u32, u32>, Rc<Cell<u32>>);
        impl Drop for Note<'_> {
            fn drop(&mut self) {
                assert!(is_fiber());
                self.1.set(self.1.get() + 1);
                // The forced unwind restarts here instead of resuming.
                let again = panic::catch_unwind(AssertUnwindSafe(|| self.0.suspend(0)));
                assert!(is_forced(&*again.unwrap_err(), self.0.id()));
                self.1.set(self.1.get() + 1);
            }
        }
        let count = Rc::new(Cell::new(0));
        let seen = count.clone();
        let mut c = Coroutine::new(move |y: &Yielder<u32, u32>, first| {
            let _note = Note(y, seen);
            y.suspend(y.suspend(first + 1) + 1)
        });
        assert!(matches!(c.resume(1), CoroutineResult::Yield(2)));
        assert!(!is_fiber());
        assert!(matches!(c.resume(5), CoroutineResult::Yield(6)));
        drop(c);
        assert_eq!(count.get(), 2);
        assert!(!is_fiber());

        // A body that never ran is dropped without ever being entered.
        let held = count.clone();
        drop(Coroutine::new(move |_: &Yielder<(), ()>, ()| held.set(9)));
        assert_eq!((count.get(), Rc::strong_count(&count)), (2, 1));
    }

    #[test]
    fn panic_payload_reaches_the_resumer_on_its_own_stack() {
        let mut c = Coroutine::new(|y: &Yielder<(), ()>, ()| {
            y.suspend(());
            panic::resume_unwind(Box::new(41_u8));
        });
        assert!(matches!(c.resume(()), CoroutineResult::Yield(())));
        let error = panic::catch_unwind(AssertUnwindSafe(|| {
            c.resume(());
        }))
        .unwrap_err();
        assert_eq!(error.downcast_ref::<u8>(), Some(&41));
        assert!(!is_fiber() && !std::thread::panicking());
        // Completed by the panic, so a later resume is refused, not executed.
        let again = panic::catch_unwind(AssertUnwindSafe(|| {
            c.resume(());
        }));
        assert!(again.is_err());
    }

    #[test]
    fn host_that_is_already_a_fiber_keeps_its_identity() {
        std::thread::spawn(|| unsafe {
            let own = ConvertThreadToFiberEx(ptr::null(), FIBER_FLAG_FLOAT_SWITCH);
            assert!(!own.is_null());
            let mut outer = Coroutine::new(|y: &Yielder<(), ()>, ()| {
                let here = current_fiber();
                let mut inner = Coroutine::new(|y: &Yielder<(), ()>, ()| y.suspend(()));
                assert!(matches!(inner.resume(()), CoroutineResult::Yield(())));
                assert_eq!(current_fiber(), here);
                y.suspend(());
                assert!(matches!(inner.resume(()), CoroutineResult::Return(())));
                assert_eq!(current_fiber(), here);
            });
            assert!(matches!(outer.resume(()), CoroutineResult::Yield(())));
            assert_eq!((is_fiber(), current_fiber()), (true, own));
            // The host may leave fiber mode between resumes.
            assert_ne!(ConvertFiberToThread(), 0);
            assert!(matches!(outer.resume(()), CoroutineResult::Return(())));
            assert!(!is_fiber());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn thread_locals_first_used_on_a_fiber_drop_once_at_thread_exit() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Count;
        impl Drop for Count {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        thread_local! { static LOCAL: Count = const { Count }; }
        // A raw OS thread has no std start-up code which could already have
        // registered a destructor.
        unsafe extern "system" fn raw(_: *mut c_void) -> u32 {
            let mut c = Coroutine::new(|_: &Yielder<(), ()>, ()| LOCAL.with(|_| ()));
            let done = matches!(c.resume(()), CoroutineResult::Return(()));
            drop(c);
            (done && DROPS.load(Ordering::SeqCst) == 0) as u32
        }
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            CreateThread, GetExitCodeThread, WaitForSingleObject, INFINITE,
        };
        unsafe {
            let thread = CreateThread(ptr::null(), 0, Some(raw), ptr::null(), 0, ptr::null_mut());
            assert!(!thread.is_null());
            assert_eq!(WaitForSingleObject(thread, INFINITE), 0);
            let mut code = 0;
            assert_ne!(GetExitCodeThread(thread, &mut code), 0);
            CloseHandle(thread);
            assert_eq!(code, 1);
        }
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }
}
