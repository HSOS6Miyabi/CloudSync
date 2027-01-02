//! CF callbacks never wait for IPC or reopen files. Coalesce progress while
//! reserving the terminal of every admitted operation, even under backpressure.
use super::*;
use std::sync::{Mutex, OnceLock};
use tokio::sync::Notify;
use std::time::{Instant, SystemTime};

pub(super) type Callback = extern "C" fn(*const u8, u32, u32, u64, u64, u64) -> u64;
const START: u32 = 0;
const PROGRESS: u32 = 1;
const COMPLETE: u32 = 2;
const ERROR: u32 = 3;
const RELEASE: u32 = 4;
const RELEASE_COMPLETE: u32 = 5;
const RELEASE_ERROR: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Fetch,
    ShellRelease,
    ProviderRelease,
}
struct Operation {
    id: u64,
    path: String,
    source: Source,
    started: bool,
    completed: u64,
    reported: u64,
    total: Option<u64>,
    terminal: Option<&'static str>,
    since: Instant,
}
#[derive(Default)]
struct Pending {
    next: u64,
    items: Vec<Operation>,
}
struct Pump {
    pending: Mutex<Pending>,
    wake: Notify,
}
static PUMP: OnceLock<Option<Arc<Pump>>> = OnceLock::new();

struct Event {
    id: u64,
    path: String,
    phase: &'static str,
    source: Source,
    completed: u64,
    total: Option<u64>,
}
impl Pending {
    fn start(&mut self, path: String, source: Source, total: Option<u64>) -> u64 {
        if self.items.len() >= 1024 {
            return 0;
        }
        if source != Source::Fetch
            && self.items.iter().any(|item| {
                item.path == path && item.source != Source::Fetch && item.terminal.is_none()
            })
        {
            return 0;
        }
        self.next = self.next.wrapping_add(1).max(1);
        self.items.push(Operation {
            id: self.next,
            path,
            source,
            started: false,
            completed: 0,
            reported: 0,
            total,
            terminal: None,
            since: Instant::now(),
        });
        self.next
    }
    fn update(&mut self, id: u64, completed: u64, terminal: Option<&'static str>) {
        if let Some(item) = self
            .items
            .iter_mut()
            .find(|i| i.id == id && i.terminal.is_none())
        {
            let bytes = completed.min(item.total.unwrap_or_default());
            // Intermediate observations can include a received HTTP prefix.
            // Terminal cache activity counts only CfExecute deliveries, even
            // when a revision change or cancellation discarded that prefix.
            // Consumers must allow this terminal count to be below advisory progress.
            item.completed = if item.source == Source::Fetch && terminal.is_some() {
                bytes
            } else {
                item.completed.max(bytes)
            };
            item.terminal = terminal;
        }
    }
    fn take(&mut self) -> Option<Event> {
        for index in 0..self.items.len() {
            let item = &mut self.items[index];
            if item.source == Source::ShellRelease
                && item.terminal.is_none()
                && item.since.elapsed() > Duration::from_secs(120)
            {
                item.terminal = Some("error");
            }
            // Start always precedes terminal; a pending advisory sample may be
            // coalesced away when terminal has already arrived.
            let (phase, done, remove) = if !item.started {
                item.started = true;
                ("start", 0, false)
            } else if let Some(terminal) = item.terminal {
                (terminal, item.completed, true)
            } else if item.completed != item.reported {
                item.reported = item.completed;
                ("progress", item.completed, false)
            } else {
                continue;
            };
            let event = Event {
                id: item.id,
                path: item.path.clone(),
                phase,
                source: item.source,
                completed: done,
                total: item.total,
            };
            if remove {
                self.items.remove(index);
            }
            return Some(event);
        }
        None
    }
}

impl Pump {
    async fn run(&self) {
        loop {
            let event = self.pending.lock().unwrap_or_else(|e| e.into_inner()).take();
            let Some(event) = event else {
                // Notify retains a permit when the callback wins the race
                // between observing the empty queue and awaiting this signal.
                let _ = tokio::time::timeout(Duration::from_secs(30), self.wake.notified()).await;
                continue;
            };
            // Only boundaries need an acknowledged write. Keep idle time
            // and the usual progress path entirely on the native async loop.
            if event.phase == "progress" {
                Self::emit(event);
                tokio::task::yield_now().await;
            } else {
                cloudsync_transfer_io::task(move || Self::emit(event)).await;
            }
        }
    }
    fn emit(event: Event) {
            let fetch = event.source == Source::Fetch;
            cloudsync_base::sync_protocol::emit_cache_transfer(
                &event.path,
                event.id,
                event.phase,
                if fetch { "hydrate" } else { "dehydrate" },
                event.completed,
                event.total,
            );
            if event.phase == "complete" || event.phase == "error" {
                let action = match (fetch, event.phase) {
                    (true, "complete") => "hydrated",
                    (false, "complete") => "dehydrated",
                    (true, _) => "hydrate-error",
                    (false, _) => "dehydrate-error",
                };
                cloudsync_base::sync_protocol::emit_activity(
                    &event.path,
                    action,
                    cloudsync_base::sync_protocol::ItemKind::File,
                    event.completed,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                );
            }
    }
    fn with<R>(&self, apply: impl FnOnce(&mut Pending) -> R) -> R {
        let value = apply(&mut self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        self.wake.notify_one();
        value
    }
}
pub(super) fn callback() -> Option<Callback> {
    if !cloudsync_base::sync_protocol::is_event_pipe_connected() {
        return None;
    }
    PUMP.get_or_init(|| {
        let pump = Arc::new(Pump {
            pending: Mutex::default(),
            wake: Notify::new(),
        });
        let worker = pump.clone();
        // No transfer stack is created just to wait for the first event.
        drop(cloudsync_base::transfer::dispatch::service(move || async move {
            worker.run().await
        }));
        Some(pump)
    })
    .as_ref()
    .map(|_| progress as Callback)
}
fn path_for(identity: &[u8]) -> Option<String> {
    let name = parse_wps(identity)
        .map(|i| i.path)
        .or_else(|_| parse(identity).map(|i| i.path))
        .or_else(|_| parse_restic(identity).map(|i| i.path))
        .ok()?;
    valid_path(&name).then_some(name)
}
extern "C" fn progress(
    raw: *const u8,
    len: u32,
    phase: u32,
    id: u64,
    done: u64,
    total: u64,
) -> u64 {
    std::panic::catch_unwind(|| -> Option<u64> {
        let pump = PUMP.get()?.as_ref()?;
        if id != 0 && matches!(phase, PROGRESS | COMPLETE | ERROR) {
            pump.with(|p| {
                p.update(
                    id,
                    done,
                    match phase {
                        COMPLETE => Some("complete"),
                        ERROR => Some("error"),
                        _ => None,
                    },
                )
            });
            return Some(id);
        }
        if raw.is_null() || len == 0 || len > 4096 {
            return None;
        }
        let path = path_for(unsafe { std::slice::from_raw_parts(raw, len as usize) })?;
        Some(pump.with(|p| match phase {
            START if total > 0 => p.start(path, Source::Fetch, Some(total)),
            RELEASE => p.start(path, Source::ShellRelease, None),
            RELEASE_COMPLETE | RELEASE_ERROR => {
                if let Some(item) = p.items.iter_mut().find(|i| {
                    i.source == Source::ShellRelease && i.path == path && i.terminal.is_none()
                }) {
                    item.terminal = Some(if phase == RELEASE_COMPLETE {
                        "complete"
                    } else {
                        "error"
                    });
                }
                0
            }
            _ => 0,
        }))
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}

pub(super) fn release(path: &Path, identity: &[u8]) -> Result<i32> {
    let active = PUMP.get().and_then(|p| p.as_ref()).and_then(|pump| {
        let name = path_for(identity)?;
        let id = pump.with(|p| p.start(name, Source::ProviderRelease, None));
        (id != 0).then_some((pump, id))
    });
    let result = super::async_io::change(path,identity,super::async_io::CacheMode::Release);
    if let Some((pump, id)) = active {
        let phase = match result {
            Ok(0) => "complete",
            Ok(_) => "cancelled",
            Err(_) => "error",
        };
        pump.with(|p| p.update(id, 0, Some(phase)));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hydration_range_failed_delivery_discards_inflight_prefix() {
        let mut queue = Pending::default();
        let id = queue.start("a.bin".into(), Source::Fetch, Some(64));
        assert_eq!(queue.take().unwrap().phase, "start");
        queue.update(id, 48, None);
        queue.update(id, 16, None);
        assert_eq!(queue.take().unwrap().completed, 48);
        queue.update(id, 32, Some("error"));
        queue.update(id, 64, Some("complete"));
        let event = queue.take().unwrap();
        assert_eq!((event.phase, event.completed), ("error", 32));
        assert!(queue.take().is_none());
    }

    #[test]
    fn ranges_and_release_have_independent_terminals() {
        let mut queue = Pending::default();
        let a = queue.start("a.bin".into(), Source::Fetch, Some(12));
        let b = queue.start("a.bin".into(), Source::Fetch, Some(24));
        let c = queue.start("b.bin".into(), Source::ProviderRelease, None);
        assert_eq!(queue.start("b.bin".into(), Source::ShellRelease, None), 0);
        assert_ne!(a, b);
        for id in [a, b, c] {
            let e = queue.take().unwrap();
            assert_eq!((e.id, e.phase), (id, "start"));
        }
        queue.update(b, 6, None);
        queue.update(b, 9, None);
        assert_eq!(queue.take().unwrap().completed, 9);
        queue.update(c, 0, Some("complete"));
        let event = queue.take().unwrap();
        assert_eq!((event.id, event.phase, event.total), (c, "complete", None));
        queue.update(b, 9, Some("error"));
        queue.update(b, 24, Some("complete"));
        assert_eq!(queue.take().unwrap().phase, "error");
        queue.update(a, 12, Some("complete"));
        assert_eq!(queue.take().unwrap().completed, 12);
        assert!(queue.take().is_none());
    }
}
