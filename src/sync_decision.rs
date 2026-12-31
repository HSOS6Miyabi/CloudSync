//! Session-scoped decisions for interactive, two-way desktop watchers.
//! Only the worker owns file identities and the authority to mutate its store.
//! The shell receives display metadata and disposable handles, never paths to
//! execute. One-shot CLI runs keep the driver's existing policy.
use crate::sync_protocol;
use anyhow::Result;
#[cfg(windows)]
use anyhow::{bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[cfg(windows)]
const PAGE: usize = 64;
pub(crate) const MAX_ROWS: usize = 500_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Both,
    Latest,
    Remote,
    Local,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Item {
    fingerprint: blake3::Hash,
    local_time: u64,
    remote_time: i64,
    local_size: u64,
    remote_size: u64,
    can_keep_local: bool,
}

impl Item {
    pub(crate) fn capture(
        identity: &impl serde::Serialize,
        local_time: u64,
        remote_time: i64,
        local_size: u64,
        remote_size: u64,
    ) -> Result<Self> {
        // Keep full-precision timestamps and identities in the fingerprint.
        Ok(Self {
            fingerprint: blake3::hash(&serde_json::to_vec(&(
                identity,
                local_time,
                remote_time,
                local_size,
                remote_size,
            ))?),
            local_time,
            remote_time,
            local_size,
            remote_size,
            can_keep_local: true,
        })
    }

    pub(crate) fn decide(&self, choice: Choice) -> Choice {
        if choice != Choice::Latest {
            return choice;
        }
        // Some providers only have whole-second precision. Never break
        // a tie, or an unknown timestamp, by silently dropping one version.
        if self.local_time == 0 || self.remote_time <= 0 {
            return Choice::Both;
        }
        match self.local_time.cmp(&(self.remote_time as u64)) {
            std::cmp::Ordering::Greater => Choice::Local,
            std::cmp::Ordering::Less => Choice::Remote,
            std::cmp::Ordering::Equal => Choice::Both,
        }
    }
}

/// A provider still has to check exclusions, both namespaces and publish
/// without replacing a concurrent writer.
pub(crate) fn sibling(path: &str) -> Result<String> {
    let (prefix, leaf) = path
        .rsplit_once('/')
        .map_or(("", path), |(dir, leaf)| (&path[..dir.len() + 1], leaf));
    let (stem, ext) = leaf
        .rsplit_once('.')
        .filter(|(a, b)| !a.is_empty() && b.len() < 32)
        .map_or((leaf, ""), |(a, _)| (a, &leaf[a.len()..]));
    let copy = format!(
        "{prefix}{} (conflict {}){ext}",
        stem.chars().take(80).collect::<String>(),
        crate::model::new_id()
    );
    anyhow::ensure!(
        crate::model::valid_path(&copy),
        "invalid conflict copy name"
    );
    Ok(copy)
}

pub(crate) type Batch = BTreeMap<String, Item>;

#[derive(Default)]
pub(crate) struct Decision {
    pub(crate) prior: Arc<Batch>,
    pub(crate) choice: Option<Choice>,
}

pub(crate) struct Control<T> {
    pub(crate) missing: MissingControl<T>,
    batch: Arc<Batch>,
    #[cfg(windows)]
    signals: Vec<(Choice, Signal)>,
}

impl<T> Default for Control<T> {
    fn default() -> Self {
        Self {
            missing: Default::default(),
            batch: Default::default(),
            #[cfg(windows)]
            signals: Vec::new(),
        }
    }
}
impl<T: MissingItem> Control<T> {
    pub(crate) fn requested(&self) -> bool {
        #[cfg(windows)]
        if self.signals.iter().any(|(_, s)| s.requested()) {
            return true;
        }
        self.missing.requested()
    }

    pub(crate) fn take(&mut self) -> Decision {
        let mut decision = Decision {
            prior: Arc::clone(&self.batch),
            choice: None,
        };
        #[cfg(windows)]
        if !self.missing.requested() {
            let mut selected = self
                .signals
                .iter()
                .filter(|(_, s)| s.requested())
                .map(|(c, _)| *c);
            if let Some(choice) = selected.next() {
                if selected.next().is_none() {
                    decision.choice = Some(choice);
                }
                self.signals.clear();
            }
        }
        decision
    }

    pub(crate) fn publish(&mut self, batch: Batch) {
        if *self.batch != batch {
            self.batch = Arc::new(batch);
            #[cfg(windows)]
            self.signals.clear();
        }
        #[cfg(windows)]
        if !self.batch.is_empty() && sync_protocol::is_event_pipe_connected() {
            if self.signals.is_empty() {
                let mut fresh = Vec::new();
                for (choice, name) in [
                    (Choice::Both, "KeepBoth"),
                    (Choice::Latest, "KeepLatest"),
                    (Choice::Remote, "KeepRemote"),
                    (Choice::Local, "KeepLocal"),
                ] {
                    let Ok(signal) = Signal::new(name) else {
                        return;
                    };
                    fresh.push((choice, signal));
                }
                self.signals = fresh;
            }
            let count = self.batch.len();
            let signal = &self.signals[0].1.id;
            let mut items = Vec::new();
            let mut offset = 0;
            for (path, item) in self.batch.iter() {
                items.push(serde_json::json!({
                    "path":path,"local_time":item.local_time,"remote_time":item.remote_time.max(0),
                    "local_size":item.local_size,"remote_size":item.remote_size,"can_local":item.can_keep_local
                }));
                if items.len() == PAGE && offset + PAGE < count {
                    sync_protocol::emit_provider_notice(
                        "cloudsync",
                        "conflict-items-v1",
                        &serde_json::json!({"signal":signal,"offset":offset,"items":items}),
                    );
                    offset += items.len();
                    items.clear();
                }
            }
            sync_protocol::emit_provider_notice(
                "cloudsync",
                "conflict-held-v1",
                &serde_json::json!({"signal":signal,"offset":offset,"count":count,"items":items,
                "latest":self.signals[1].1.id,"remote":self.signals[2].1.id,"local":self.signals[3].1.id}),
            );
        }
    }
}

pub(crate) trait MissingItem: Eq {
    const PROVIDER: &'static str;
    fn file(&self) -> bool;
    fn children(&self) -> usize;
    fn online(&self) -> bool {
        false
    }
    fn blocked(&self) -> &'static str;
}

#[derive(PartialEq, Eq)]
pub(crate) struct Request<T> {
    pub(crate) targets: BTreeMap<String, T>,
    pub(crate) uploads: BTreeSet<String>,
    pub(crate) removals: BTreeMap<String, T>,
}
impl<T> Default for Request<T> {
    fn default() -> Self {
        Self {
            targets: BTreeMap::new(),
            uploads: BTreeSet::new(),
            removals: BTreeMap::new(),
        }
    }
}

pub(crate) struct MissingControl<T> {
    #[cfg(windows)]
    event: Option<Signal>,
    #[cfg(windows)]
    verify: Option<Signal>,
    #[cfg(windows)]
    selection: Option<Selection>,
    offered: Request<T>,
}

impl<T> Default for MissingControl<T> {
    fn default() -> Self {
        Self {
            #[cfg(windows)]
            event: None,
            #[cfg(windows)]
            verify: None,
            #[cfg(windows)]
            selection: None,
            offered: Default::default(),
        }
    }
}
impl<T: MissingItem> MissingControl<T> {
    pub(crate) fn requested(&self) -> bool {
        #[cfg(windows)]
        {
            self.event.as_ref().is_some_and(Signal::requested)
                || self.verify.as_ref().is_some_and(Signal::requested)
                || self.selection.as_ref().is_some_and(|s| s.ready.requested())
        }
        #[cfg(not(windows))]
        false
    }

    pub(crate) fn take(&mut self) -> Request<T> {
        if !self.requested() {
            return Request::default();
        }
        #[cfg(windows)]
        {
            let previous = std::mem::take(self);
            let all = previous.event.as_ref().is_some_and(Signal::requested);
            let verify = previous.verify.as_ref().is_some_and(Signal::requested);
            if let Some(selection) = previous.selection.filter(|s| s.ready.requested()) {
                // Two contradictory clicks, malformed input or an expired
                // mapping never grant permission to remove an item.
                if all || verify {
                    return Request::default();
                }
                return selection.consume(previous.offered).unwrap_or_default();
            }
            if verify && !all {
                return Request {
                    uploads: previous.offered.uploads,
                    ..Request::default()
                };
            }
            if all && !verify {
                return previous.offered;
            }
        }
        Request::default()
    }

    pub(crate) fn publish(&mut self, request: Request<T>) {
        if request != self.offered {
            *self = Self::default();
            self.offered = request;
        }
        #[cfg(windows)]
        if (!self.offered.targets.is_empty() || !self.offered.uploads.is_empty())
            && sync_protocol::is_event_pipe_connected()
        {
            let count = self.offered.targets.len();
            // Keep an open dialog valid only across identical passes.
            if self.event.is_none() {
                self.event = Signal::new("Restore").ok();
                if !self.offered.uploads.is_empty() {
                    self.verify = Signal::new("Verify").ok();
                }
                if count > 0 {
                    self.selection = Selection::new(count).ok();
                }
            }
            if let Some(signal) = &self.event {
                // A workspace can have far more items than fit in a frame.
                // Desktop stages the pages and publishes a single question
                // only after checking the terminal count and session.
                let mut page = Vec::new();
                let mut offset = 0;
                for (path, item) in &self.offered.targets {
                    page.push(serde_json::json!({
                        "path":path, "file":item.file(),
                        "children":item.children(),
                        "online":item.online(),
                        "blocked":item.blocked(),
                    }));
                    if page.len() == PAGE && offset + PAGE < count {
                        sync_protocol::emit_provider_notice(
                            T::PROVIDER,
                            "repair-items-v1",
                            &serde_json::json!({"signal": signal.id, "offset":offset, "items":page}),
                        );
                        offset += page.len();
                        page.clear();
                    }
                }
                sync_protocol::emit_provider_notice(
                    T::PROVIDER,
                    "repair-held-v1",
                    &serde_json::json!({"signal":signal.id, "count":count, "offset":offset, "items":page,
                        "apply":self.selection.as_ref().map_or("", |s| s.ready.id.as_str()),
                        "verify":self.verify.as_ref().map_or("", |s| s.id.as_str()),
                        "uploads":self.offered.uploads.len()}),
                );
            }
        }
    }
}

// The selection is a byte per displayed row, in the worker's exact order.
// 0 means keep pending, 1 restore locally, 2 remove the reviewed cloud copy.
// The OS discards the mapping when both handles close. Nothing on disk,
// including a stale sync.request, can authorize a destructive choice.
#[cfg(windows)]
struct Selection {
    ready: Signal,
    mapping: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl Selection {
    fn new(count: usize) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS, INVALID_HANDLE_VALUE},
            System::Memory::{CreateFileMappingW, PAGE_READWRITE},
        };
        ensure!(
            count > 0 && count <= MAX_ROWS,
            "sync selection size invalid"
        );
        let ready = Signal::new("Apply")?;
        let name = format!(r"Local\CloudSync-Selection-{}", ready.id);
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                count as u32,
                wide.as_ptr(),
            )
        };
        ensure!(!handle.is_null(), "sync selection storage unavailable");
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let mapping = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        ensure!(!existed, "sync selection storage already exists");
        Ok(Self { ready, mapping })
    }

    fn consume<T: MissingItem>(self, offered: Request<T>) -> Result<Request<T>> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Memory::{MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ};
        let n = offered.targets.len();
        ensure!(n > 0 && n <= MAX_ROWS, "sync selection count changed");
        let mut mask = vec![0u8; n];
        // The sender closes its view before signalling. Only ever use a
        // bounded private copy, never a slice referencing writable shared data.
        unsafe {
            let view = MapViewOfFile(self.mapping.as_raw_handle(), FILE_MAP_READ, 0, 0, n);
            ensure!(!view.Value.is_null(), "sync selection unavailable");
            std::ptr::copy_nonoverlapping(view.Value.cast::<u8>(), mask.as_mut_ptr(), n);
            UnmapViewOfFile(view);
        }
        let mut request = Request::default();
        for ((path, item), choice) in offered.targets.into_iter().zip(mask) {
            match choice {
                0 => {}
                1 => {
                    request.targets.insert(path, item);
                }
                2 if item.blocked().is_empty() => {
                    request.removals.insert(path, item);
                }
                _ => bail!("sync selection invalid or protected"),
            }
        }
        ensure!(
            request.targets.is_empty() || request.removals.is_empty(),
            "contradictory sync choices"
        );
        // The selection authorizes only the displayed missing items.
        // A separate capability permits a full read-back of pending uploads.
        Ok(request)
    }
}

#[cfg(windows)]
pub(crate) struct Signal {
    pub(crate) id: String,
    handle: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl Signal {
    pub(crate) fn new(action: &'static str) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
            System::Threading::CreateEventW,
        };
        let id = uuid::Uuid::new_v4().simple().to_string();
        let name = format!(r"Local\CloudSync-{action}-{id}");
        let wide: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        // Manual-reset so the wake-up probe cannot consume the request.
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, wide.as_ptr()) };
        ensure!(!handle.is_null(), "sync review event unavailable");
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        ensure!(!existed, "sync review event already exists");
        Ok(Self { id, handle })
    }

    pub(crate) fn requested(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
        };
        unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }
}

// The other two-way adapters can use the same event protocol without
// importing WPS types. Operation-specific guards remain in each adapter.
#[derive(PartialEq, Eq)]
struct Absent {
    digest: blake3::Hash,
    online: bool,
    file: bool,
    children: usize,
    blocked: &'static str,
}
impl MissingItem for Absent {
    const PROVIDER: &'static str = "cloudsync";
    fn online(&self) -> bool {
        self.online
    }
    fn file(&self) -> bool {
        self.file
    }
    fn children(&self) -> usize {
        self.children
    }
    fn blocked(&self) -> &'static str {
        self.blocked
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MissingChoice {
    Hold,
    Restore,
    Remove,
}

/// Owned by exactly one watcher. A decision lasts one scan. A file which
/// changed during the question is held again, even if its name is unchanged.
#[derive(Default)]
pub(crate) struct Review {
    control: Control<Absent>,
    #[cfg(windows)]
    issue_tree:crate::cloud::IssueTree,
    #[cfg(windows)]
    root:std::path::PathBuf,
    pub(crate) online: bool,
    state: Option<std::path::PathBuf>,
    decision: Decision,
    requested: Request<Absent>,
    conflicts: Batch,
    absent: Request<Absent>,
    restored: BTreeSet<String>,
    observed_removals: BTreeSet<String>,
    resolved: usize,
}

impl Review {
    pub(crate) fn begin(&mut self, _root:&std::path::Path, state: &std::path::Path, observer: Option<&crate::observer::Observer>) {
        if !cfg!(windows)
            || !(sync_protocol::is_event_pipe_connected() || sync_protocol::is_event_pipe_failed())
        {
            *self = Self::default();
            return;
        }
        #[cfg(windows)]
        {self.root=_root.to_owned();}
        self.state = Some(state.to_owned());
        self.observed_removals = observer.map(|o| o.take_removals()).unwrap_or_default();
        // An earlier offline disappearance can't become a live deletion by
        // reusing the same path during a later pass.
        self.observed_removals.retain(|path| !self.control.missing.offered.targets.contains_key(path));
        self.decision = self.control.take();
        self.requested = self.control.missing.take();
        self.conflicts.clear();
        self.absent = Request::default();
        self.restored.clear();
        self.resolved = 0;
    }

    pub(crate) fn active(&self) -> bool {
        self.state.is_some()
    }
    pub(crate) fn requested(&self) -> bool {
        self.control.requested()
    }
    pub(crate) fn pending(&self) -> bool {
        !self.control.batch.is_empty() || !self.control.missing.offered.targets.is_empty()
    }

    fn live(&self) -> bool {
        self.state.as_deref().is_some_and(|state| {
            let files = crate::sync_runtime::ControlFiles::new(state);
            sync_protocol::is_event_pipe_connected()
                && !files.pause_active().unwrap_or(true)
                && !files.stop_pending().unwrap_or(true)
                && !files.detach_path().try_exists().unwrap_or(true)
        })
    }

    /// None holds both versions. A prior approval can never extend to a new
    /// path, a new identity or a renamed replacement in the next scan.
    pub(crate) fn already_compared(&self, path: &str, item: &Item) -> bool {
        self.decision.prior.get(path) == Some(item)
    }

    pub(crate) fn file(&mut self, path: &str, item: Item) -> Result<Option<Choice>> {
        anyhow::ensure!(
            self.active() && crate::model::valid_path(path),
            "invalid conflict review"
        );
        if let Some(choice) = self.decision.choice.filter(|c| {
            self.decision.prior.get(path) == Some(&item)
                && self.live()
                && (item.can_keep_local || matches!(c, Choice::Both | Choice::Remote))
        }) {
            self.resolved += 1;
            return Ok(Some(item.decide(choice)));
        }
        anyhow::ensure!(self.conflicts.len() < MAX_ROWS, "too many files to review");
        self.conflicts.insert(path.to_owned(), item);
        Ok(None)
    }

    /// The two ordinary storage engines share a content planner, but keep
    /// their own journal, staging, scope and publication implementations.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ordinary_plan(
        &mut self,
        path: &str,
        base: Option<&crate::ordinary_file::Identity>,
        left: &crate::ordinary_reconcile::Seen,
        right: &crate::ordinary_reconcile::Seen,
        initial: crate::ordinary_reconcile::Plan,
        facts: &impl serde::Serialize,
        local_time: u64,
        remote_time: i64,
        can_update: bool,
        can_delete: bool,
    ) -> Result<Option<(crate::ordinary_reconcile::Plan, bool)>> {
        use crate::ordinary_reconcile::{Plan, Seen, Side};
        if self.active() {
            let prior = base.map(|b| (&b.digest, b.size));
            match (left, right) {
                (Seen::File(l), Seen::File(r)) if initial == Plan::Conflict => {
                    let mut item = Item::capture(
                        &(facts, prior, &l.digest, &r.digest),
                        local_time,
                        remote_time,
                        l.size,
                        r.size,
                    )?;
                    item.can_keep_local = can_update;
                    let Some(choice) = self.file(path, item)? else {
                        return Ok(None);
                    };
                    let action = if choice == Choice::Local {
                        Plan::Copy {
                            from: Side::Local,
                            content: l.clone(),
                            expected: Some(r.clone()),
                        }
                    } else {
                        Plan::Copy {
                            from: Side::Remote,
                            content: r.clone(),
                            expected: Some(l.clone()),
                        }
                    };
                    return Ok(Some((action, choice == Choice::Both)));
                }
                (Seen::Missing, Seen::File(r)) if base.is_some() => {
                    let blocked = if base != Some(r) {
                        "changed"
                    } else if !can_delete {
                        "protected"
                    } else {
                        ""
                    };
                    let action = match self.missing(
                        path,
                        &(facts, prior, &r.digest, r.size),
                        true,
                        0,
                        blocked,
                        matches!(initial, Plan::Delete { side: Side::Remote, .. }),
                    )? {
                        MissingChoice::Hold => return Ok(None),
                        MissingChoice::Restore => Plan::Copy {
                            from: Side::Remote,
                            content: r.clone(),
                            expected: None,
                        },
                        MissingChoice::Remove => Plan::Delete {
                            side: Side::Remote,
                            expected: r.clone(),
                        },
                    };
                    return Ok(Some((action, false)));
                }
                _ => {}
            }
        }
        Ok(Some((initial, false)))
    }

    pub(crate) fn ancestor(&self, path: &str) -> Option<MissingChoice> {
        let mut p = path;
        while let Some((parent, _)) = p.rsplit_once('/') {
            if self.absent.targets.contains_key(parent) {
                return Some(MissingChoice::Hold);
            }
            if self.restored.contains(parent) {
                return Some(MissingChoice::Restore);
            }
            p = parent;
        }
        None
    }

    pub(crate) fn missing(
        &mut self,
        path: &str,
        identity: &impl serde::Serialize,
        file: bool,
        children: usize,
        blocked: &'static str,
        propagate_removal: bool,
    ) -> Result<MissingChoice> {
        anyhow::ensure!(
            self.active() && crate::model::valid_path(path) && children <= MAX_ROWS,
            "invalid missing item review"
        );
        if let Some(inherited) = self.ancestor(path) {
            return Ok(inherited);
        }
        let item = Absent {
            online: self.online,
            digest: blake3::hash(&serde_json::to_vec(identity)?),
            file,
            children,
            blocked,
        };
        if self.requested.targets.get(path) == Some(&item) && self.live() {
            if !file {
                self.restored.insert(path.to_owned());
            }
            return Ok(MissingChoice::Restore);
        }
        let observed = propagate_removal && self.observed_removals.remove(path);
        if blocked.is_empty() && (observed || self.requested.removals.get(path) == Some(&item)) && self.live() {
            return Ok(MissingChoice::Remove);
        }
        anyhow::ensure!(
            self.absent.targets.len() < MAX_ROWS,
            "too many missing items to review"
        );
        self.absent.targets.insert(path.to_owned(), item);
        Ok(MissingChoice::Hold)
    }

    pub(crate) fn summary(&mut self, files: u64, bytes: u64, extra: Option<&serde_json::Value>) {
        if !self.active() {
            sync_protocol::emit_sync_summary(files, bytes, extra);
            return;
        }
        let mut data = extra.cloned().unwrap_or_else(|| serde_json::json!({}));
        let n = self
            .absent
            .targets
            .values()
            .filter(|item| item.file)
            .count();
        data["retained_remote_files"] = n.into();
        data["retained_remote_directories"] = (self.absent.targets.len() - n).into();
        data["file_conflicts"] = self.conflicts.len().into();
        data["resolved_file_conflicts"] = self.resolved.into();
        for (path, item) in self.absent.targets.iter().take(20) {
            use sync_protocol::ItemKind;
            let (action, kind) = if item.file {
                ("retained-remote-file", ItemKind::File)
            } else {
                ("retained-remote-dir", ItemKind::Dir)
            };
            sync_protocol::emit_activity(
                path,
                action,
                kind,
                0,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        sync_protocol::emit_sync_summary(files, bytes, Some(&data));
        #[cfg(windows)]
        if self.active(){
            self.issue_tree.project(&self.root,self.conflicts.keys().map(|path|(path.as_str(),false)),true);
        }
        self.control.publish(std::mem::take(&mut self.conflicts));
        self.control
            .missing
            .publish(std::mem::take(&mut self.absent));
        self.decision = Decision::default();
        self.requested = Request::default();
        self.state = None;
    }
}

pub(crate) fn modified(path: &std::path::Path) -> Option<std::time::Duration> {
    std::fs::symlink_metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
}

pub(crate) fn preserve_sibling(
    area: &crate::ordinary_file::StagingArea,
    source: &std::path::Path,
    dest: &std::path::Path,
    expected: &crate::ordinary_file::Identity,
) -> Result<()> {
    let stage = area.snapshot(source, expected.size)?;
    anyhow::ensure!(stage.identity() == expected, "conflict source changed");
    area.publish_new(stage, dest)?;
    crate::model::sync_dir(
        dest.parent()
            .ok_or_else(|| anyhow::anyhow!("missing conflict parent"))?,
    )?;
    let actual = crate::ordinary_file::copy_checked(
        &mut std::fs::File::open(dest)?,
        &mut std::io::sink(),
        expected.size,
    )?;
    anyhow::ensure!(&actual == expected, "published conflict copy changed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn latest_is_per_file_and_unknown_or_equal_means_both() -> Result<()> {
        for (local, remote, choice) in [
            (0, 7, Choice::Both),
            (7, -1, Choice::Both),
            (7, 7, Choice::Both),
            (8, 7, Choice::Local),
            (6, 7, Choice::Remote),
        ] {
            let item = Item::capture(&"one", local, remote, 1, 1)?;
            assert_eq!(item.decide(Choice::Latest), choice);
            assert_eq!(item.decide(Choice::Both), Choice::Both);
            assert_ne!(item, Item::capture(&"two", local, remote, 1, 1)?);
        }
        Ok(())
    }
    #[test]
    fn held_folder_covers_only_its_actual_descendants() -> Result<()> {
        let mut session = Review::default();
        session.state = Some("state".into());
        assert_eq!(
            session.missing("a", &"id", false, 2, "nonempty", true)?,
            MissingChoice::Hold
        );
        assert_eq!(
            session.missing("a/b/c", &"id2", true, 0, "", true)?,
            MissingChoice::Hold
        );
        assert_eq!(session.ancestor("another/c"), None);
        assert_eq!(session.absent.targets.len(), 1);
        Ok(())
    }
}
