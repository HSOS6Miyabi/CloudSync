//! A single ordinary transfer on a workspace. Backends supply only observed
//! byte positions and the verified outcome. Shell ownership and IPC are
//! resolved here. No speculative progress for scans or preparatory hashing.
use super::explorer::{Direction, ExplorerPlan, TransferProgress};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

// Intermediate display refresh is deliberately coalesced; the first positive
// position and the final byte position bypass this throttle.
const PROGRESS_UPDATE_INTERVAL: Duration = Duration::from_millis(250);

/// A failed, interrupted, or abandoned transfer drops its plan. The plan
/// closes admission to callbacks and clears only its own display witnesses.
#[must_use]
#[doc(hidden)] pub struct FileProgress {
    plan: Option<ExplorerPlan>,
    target: PathBuf,
    callback: Option<TransferProgress>,
    size: u64,
    // Highest observed cumulative transfer position, including samples
    // coalesced for the UI. The caller selects logical or stored/wire bytes
    // and must use that same domain for size and every position. The high-
    // water mark is separate from published time and does not assert commit.
    seen: u64,
    last: Instant,
}

impl FileProgress {
    #[doc(hidden)] pub fn start(
        root: &Path,
        name: &str,
        upload: bool,
        size: u64,
        local_id: Option<&str>,
    ) -> Self {
        let mut this = Self {
            plan: None,
            target: PathBuf::new(),
            callback: None,
            size,
            seen: 0,
            last: Instant::now(),
        };
        if !crate::model::valid_path(name) {
            return this;
        }
        // No arbitrary directory becomes a sync root through display.
        // Unregistered drivers still have a real desktop transfer row.
        let shell = registered(root);
        if !shell && !crate::sync_protocol::is_event_pipe_connected() {
            return this;
        }
        let target = root.join(name);
        let direction = if upload {
            Direction::Upload
        } else {
            Direction::Download
        };
        let mut plan = ExplorerPlan::single(root, &target, size, direction, shell);
        this.callback = plan.begin(&target, local_id, local_id.is_none());
        this.plan = Some(plan);
        this.target = target;
        this
    }

    /// Ignore repeated, regressing or out-of-bounds cumulative callbacks;
    /// retries must not add bytes twice. Update the high-water mark even
    /// when display feedback is unavailable or throttled.
    #[doc(hidden)] pub fn position(&mut self, done: u64) {
        if done > self.size || done <= self.seen {
            return;
        }
        let first = self.seen == 0;
        self.seen = done;
        if let Some(cb) = &self.callback {
            if first || done == self.size || self.last.elapsed() >= PROGRESS_UPDATE_INTERVAL {
                cb(done, self.size);
                self.last = Instant::now();
            }
        }
    }

    /// Short-lived wrappers share this transfer's high-water mark; they do
    /// not begin a new stream. Use for ordered, non-replayed writes only,
    /// never report those same bytes separately through position(). A new
    /// stream or replay requires an explicit progress accounting boundary.
    #[doc(hidden)] pub fn writer<'a, W: Write>(&'a mut self, inner: &'a mut W) -> impl Write + 'a {
        ProgressWriter {
            inner,
            progress: self,
        }
    }

    /// Called only after the provider has verified the operation's outcome.
    /// A byte callback reaching size (even at 100%) is not such proof.
    /// On error, interruption or abandonment let Drop close the plan instead.
    #[doc(hidden)] pub fn complete(mut self) {
        if self.plan.is_some() {
            self.position(self.size);
            if let Some(mut plan) = self.plan.take() {
                plan.finish(&self.target, true, None);
            }
        }
    }
}

struct ProgressWriter<'a, W> {
    inner: &'a mut W,
    progress: &'a mut FileProgress,
}
impl<W: Write> Write for ProgressWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Count only bytes the inner writer actually accepted, not the
        // requested buffer length. Flush/durable publication remain the
        // caller's responsibility; this updates display, not sync state.
        let n = self.inner.write(bytes)?;
        self.progress
            .position(self.progress.seen.saturating_add(n as u64));
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(not(windows))]
fn registered(_: &Path) -> bool {
    false
}

#[cfg(windows)]
fn registered(root: &Path) -> bool {
    use std::sync::Mutex;
    // Cache only misses. A stale miss delays optional visual feedback,
    // whereas a stale hit could stamp a directory owned by somebody else.
    static MISS: Mutex<Option<(PathBuf, Instant)>> = Mutex::new(None);
    if MISS.lock().ok().is_some_and(|m| {
        m.as_ref()
            .is_some_and(|(path, stamp)| path == root && stamp.elapsed() < Duration::from_secs(5))
    }) {
        return false;
    }
    if crate::cloud_native::owned_root(root).unwrap_or(false)
        && crate::cloud_native::explorer_registered(root).unwrap_or(false)
    {
        return true;
    }
    if let Ok(mut m) = MISS.lock() {
        *m = Some((root.to_owned(), Instant::now()));
    }
    false
}
