//! A single ordinary transfer on a workspace. Backends supply only observed
//! byte positions and the verified outcome. Shell ownership and IPC are
//! resolved here. No speculative progress for scans or preparatory hashing.
use super::explorer::{Direction, ExplorerPlan, TransferProgress};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// A failed, interrupted, or abandoned transfer drops its plan. The plan
/// closes admission to callbacks and clears only its own display witnesses.
#[must_use]
pub(crate) struct FileProgress {
    plan: Option<ExplorerPlan>,
    target: PathBuf,
    callback: Option<TransferProgress>,
    size: u64,
    seen: u64,
    last: Instant,
}

impl FileProgress {
    pub(crate) fn start(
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

    pub(crate) fn position(&mut self, done: u64) {
        if done > self.size || done <= self.seen {
            return;
        }
        let first = self.seen == 0;
        self.seen = done;
        if let Some(cb) = &self.callback {
            if first || done == self.size || self.last.elapsed() >= Duration::from_millis(250) {
                cb(done, self.size);
                self.last = Instant::now();
            }
        }
    }

    pub(crate) fn writer<'a, W: Write>(&'a mut self, inner: &'a mut W) -> impl Write + 'a {
        ProgressWriter {
            inner,
            progress: self,
        }
    }

    pub(crate) fn complete(mut self) {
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
    if crate::cloud::owned_root(root).unwrap_or(false)
        && crate::cloud::explorer_registered(root).unwrap_or(false)
    {
        return true;
    }
    if let Ok(mut m) = MISS.lock() {
        *m = Some((root.to_owned(), Instant::now()));
    }
    false
}
