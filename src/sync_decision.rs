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

#[cfg(any(windows, test))]
const PAGE: usize = 64;

// Both desktop offer protocols keep the last page in the terminal envelope.
// Even exact multiples of PAGE have a nonempty terminal page; an empty
// iterator emits one empty terminal (used by upload-only verification).
#[cfg(any(windows, test))]
fn offer_pages<I, F>(items: I, mut emit: F)
where
    I: ExactSizeIterator<Item = serde_json::Value>,
    F: FnMut(usize, bool, &[serde_json::Value]),
{
    let count = items.len();
    let mut page = Vec::new();
    let mut offset = 0;
    for item in items {
        page.push(item);
        if page.len() == PAGE && offset + PAGE < count {
            emit(offset, false, &page);
            offset += page.len();
            page.clear();
        }
    }
    emit(offset, true, &page);
}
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
    pub(crate) local_retained: LocalRetainedControl,
    batch: Arc<Batch>,
    #[cfg(windows)]
    signals: Vec<(Choice, Signal)>,
}

impl<T> Default for Control<T> {
    fn default() -> Self {
        Self {
            missing: Default::default(),
            local_retained: Default::default(),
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
        self.missing.requested() || self.local_retained.requested()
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
            offer_pages(
                self.batch.iter().map(|(path, item)| serde_json::json!({
                    "path":path,"local_time":item.local_time,"remote_time":item.remote_time.max(0),
                    "local_size":item.local_size,"remote_size":item.remote_size,"can_local":item.can_keep_local
                })),
                |offset, terminal, items| {
                    if terminal {
                        sync_protocol::emit_provider_notice(
                            "cloudsync",
                            "conflict-held-v1",
                            &serde_json::json!({"signal":signal,"offset":offset,"count":count,"items":items,
                            "latest":self.signals[1].1.id,"remote":self.signals[2].1.id,"local":self.signals[3].1.id}),
                        );
                    } else {
                        sync_protocol::emit_provider_notice(
                            "cloudsync",
                            "conflict-items-v1",
                            &serde_json::json!({"signal":signal,"offset":offset,"items":items}),
                        );
                    }
                },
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
                offer_pages(
                    self.offered.targets.iter().map(|(path, item)| serde_json::json!({
                        "path":path, "file":item.file(),
                        "children":item.children(),
                        "online":item.online(),
                        "blocked":item.blocked(),
                    })),
                    |offset, terminal, items| {
                        if terminal {
                            sync_protocol::emit_provider_notice(
                                T::PROVIDER,
                                "repair-held-v1",
                                &serde_json::json!({"signal":signal.id, "count":count, "offset":offset, "items":items,
                                    "apply":self.selection.as_ref().map_or("", |s| s.ready.id.as_str()),
                                    "verify":self.verify.as_ref().map_or("", |s| s.id.as_str()),
                                    "uploads":self.offered.uploads.len()}),
                            );
                        } else {
                            sync_protocol::emit_provider_notice(
                                T::PROVIDER,
                                "repair-items-v1",
                                &serde_json::json!({"signal":signal.id, "offset":offset, "items":items}),
                            );
                        }
                    },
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
pub(crate) enum LocalRetainedChoice {
    Hold,
    KeepAndUpload,
    RecycleLocal,
    ExcludeLocal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalRetainedInfo {
    pub(crate) digest: blake3::Hash,
    pub(crate) children: usize,
    pub(crate) has_excluded: bool,
    pub(crate) blocked: &'static str,
}

impl LocalRetainedInfo {
    pub(crate) fn capture(
        identity: &impl serde::Serialize,
        children: usize,
        has_excluded: bool,
        blocked: &'static str,
    ) -> Result<Self> {
        Ok(Self {
            digest: blake3::hash(&serde_json::to_vec(&(
                identity,
                children,
                has_excluded,
                blocked,
            ))?),
            children,
            has_excluded,
            blocked,
        })
    }
}

#[derive(Default)]
pub(crate) struct LocalRetainedDecision {
    pub(crate) prior: BTreeMap<String, LocalRetainedInfo>,
    pub(crate) choices: BTreeMap<String, LocalRetainedChoice>,
}

#[derive(Default)]
pub(crate) struct LocalRetainedControl {
    #[cfg(windows)]
    selection: Option<LocalRetainedSelection>,
    offered: BTreeMap<String, LocalRetainedInfo>,
}

impl LocalRetainedControl {
    pub(crate) fn requested(&self) -> bool {
        #[cfg(windows)]
        {
            self.selection.as_ref().is_some_and(|s| s.ready.requested())
        }
        #[cfg(not(windows))]
        false
    }

    pub(crate) fn take(&mut self) -> LocalRetainedDecision {
        if !self.requested() {
            return LocalRetainedDecision::default();
        }
        #[cfg(windows)]
        {
            let previous = std::mem::take(self);
            if let Some(selection) = previous.selection.filter(|s| s.ready.requested()) {
                return selection.consume(previous.offered).unwrap_or_default();
            }
        }
        LocalRetainedDecision::default()
    }

    pub(crate) fn publish(&mut self, items: BTreeMap<String, LocalRetainedInfo>) {
        if items != self.offered {
            *self = Self::default();
            self.offered = items;
        }
        #[cfg(windows)]
        if !self.offered.is_empty() && sync_protocol::is_event_pipe_connected() {
            let count = self.offered.len();
            if self.selection.is_none() {
                self.selection = LocalRetainedSelection::new(count).ok();
            }
            if let Some(selection) = &self.selection {
                let signal = selection.ready.id.as_str();
                offer_pages(
                    self.offered.iter().map(|(path, info)| {
                        serde_json::json!({
                            "path": path,
                            "children": info.children,
                            "has_excluded": info.has_excluded,
                            "blocked": info.blocked,
                        })
                    }),
                    |offset, terminal, page| {
                        if terminal {
                            sync_protocol::emit_provider_notice(
                                "cloudsync",
                                "local-retained-v1",
                                &serde_json::json!({
                                    "signal": signal,
                                    "apply": signal,
                                    "count": count,
                                    "offset": offset,
                                    "items": page,
                                }),
                            );
                        } else {
                            sync_protocol::emit_provider_notice(
                                "cloudsync",
                                "local-retained-items-v1",
                                &serde_json::json!({
                                    "signal": signal,
                                    "offset": offset,
                                    "items": page,
                                }),
                            );
                        }
                    },
                );
            }
        }
    }
}

#[cfg(any(windows, test))]
fn decode_local_retained_mask(
    offered: BTreeMap<String, LocalRetainedInfo>,
    mask: &[u8],
) -> Result<LocalRetainedDecision> {
    anyhow::ensure!(
        !offered.is_empty() && offered.len() == mask.len(),
        "local retained selection count changed"
    );
    let mut prior = BTreeMap::new();
    let mut choices = BTreeMap::new();
    for ((path, info), &byte) in offered.into_iter().zip(mask.iter()) {
        let choice = match byte {
            0 => LocalRetainedChoice::Hold,
            1 => LocalRetainedChoice::KeepAndUpload,
            2 if info.blocked.is_empty() => LocalRetainedChoice::RecycleLocal,
            3 => LocalRetainedChoice::ExcludeLocal,
            _ => anyhow::bail!("local retained selection invalid or protected"),
        };
        if choice != LocalRetainedChoice::Hold {
            choices.insert(path.clone(), choice);
        }
        prior.insert(path, info);
    }
    Ok(LocalRetainedDecision { prior, choices })
}

#[cfg(windows)]
struct LocalRetainedSelection {
    ready: Signal,
    mapping: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl LocalRetainedSelection {
    fn new(count: usize) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS, INVALID_HANDLE_VALUE},
            System::Memory::{CreateFileMappingW, PAGE_READWRITE},
        };
        ensure!(
            count > 0 && count <= MAX_ROWS,
            "local retained selection size invalid"
        );
        let ready = Signal::new("LocalRetained-Apply")?;
        let name = format!(r"Local\CloudSync-LocalRetained-Selection-{}", ready.id);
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
        ensure!(!handle.is_null(), "local retained selection storage unavailable");
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let mapping = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) };
        ensure!(!existed, "local retained selection storage already exists");
        Ok(Self { ready, mapping })
    }

    fn consume(self, offered: BTreeMap<String, LocalRetainedInfo>) -> Result<LocalRetainedDecision> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Memory::{MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ};
        let n = offered.len();
        ensure!(n > 0 && n <= MAX_ROWS, "local retained selection count changed");
        let mut mask = vec![0u8; n];
        unsafe {
            let view = MapViewOfFile(self.mapping.as_raw_handle(), FILE_MAP_READ, 0, 0, n);
            ensure!(!view.Value.is_null(), "local retained selection unavailable");
            std::ptr::copy_nonoverlapping(view.Value.cast::<u8>(), mask.as_mut_ptr(), n);
            UnmapViewOfFile(view);
        }
        decode_local_retained_mask(offered, &mask)
    }
}

/// Bounded scan counting local descendants and flagging hidden/reparse/special entries.
pub(crate) fn count_local_dir_children(dir: &std::path::Path) -> (usize, bool) {
    let mut count = 0usize;
    let mut has_special = false;
    let mut walker = walkdir::WalkDir::new(dir).follow_links(false).min_depth(1).into_iter();
    while let Some(entry_res) = walker.next() {
        let Ok(entry) = entry_res else {
            has_special = true;
            continue;
        };
        count = count.saturating_add(1);
        if let Ok(meta) = std::fs::symlink_metadata(entry.path()) {
            if meta.file_type().is_symlink() {
                has_special = true;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & (0x2 | 0x4 | 0x400) != 0 {
                    has_special = true;
                }
            }
            #[cfg(not(windows))]
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with('.'))
            {
                has_special = true;
            }
        }
        if count >= 10_000 {
            break;
        }
    }
    (count, has_special)
}

/// Safely move a verified local directory inside `root` to the Windows Recycle Bin.
pub(crate) fn move_dir_to_recycle_bin(
    root: &std::path::Path,
    rel: &str,
    expected_file_key: &str,
) -> Result<()> {
    anyhow::ensure!(crate::model::valid_path(rel), "invalid recycle directory path");
    let full = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    let root_canon = std::fs::canonicalize(root)?;
    let full_meta = std::fs::symlink_metadata(&full)?;
    anyhow::ensure!(
        full_meta.is_dir() && !full_meta.file_type().is_symlink(),
        "recycle target is not an ordinary directory: {rel}"
    );
    let full_canon = std::fs::canonicalize(&full)?;
    anyhow::ensure!(
        full_canon.starts_with(&root_canon) && full_canon != root_canon,
        "recycle target escaped workspace root: {rel}"
    );
    if !expected_file_key.is_empty() {
        let actual_key = crate::model::file_key(&full, &full_meta);
        anyhow::ensure!(
            actual_key == expected_file_key,
            "recycle target identity changed: {rel}"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::{
            SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
            FO_DELETE, SHFILEOPSTRUCTW,
        };
        let mut raw_path = full.as_os_str().to_os_string();
        let mut clean = raw_path.to_string_lossy().into_owned();
        if let Some(stripped) = clean.strip_prefix(r"\\?\") {
            clean = stripped.to_owned();
        }
        raw_path = std::ffi::OsString::from(clean);
        let wide: Vec<u16> = raw_path
            .encode_wide()
            .chain(std::iter::once(0))
            .chain(std::iter::once(0))
            .collect();
        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: wide.as_ptr(),
            pTo: std::ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };
        let rc = unsafe { SHFileOperationW(&mut op) };
        anyhow::ensure!(
            rc == 0 && op.fAnyOperationsAborted == 0,
            "Recycle Bin move failed for {rel} (code {rc})"
        );
        anyhow::ensure!(!full.exists(), "directory still present after Recycle Bin move: {rel}");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("recycle bin deletion requires Windows: {rel}")
    }
}

/// Add a retained local directory to manual exclusions atomically.
pub(crate) fn exclude_local_dir(state_dir: &std::path::Path, rel: &str) -> Result<()> {
    crate::exclusions::set_manual(state_dir, rel, true)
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
    local_retained_decision: LocalRetainedDecision,
    conflicts: Batch,
    absent: Request<Absent>,
    local_retained_items: BTreeMap<String, LocalRetainedInfo>,
    restored: BTreeSet<String>,
    observed_removals: BTreeSet<String>,
    /// Removals that were decided but could not be carried out. Kept over
    /// failed passes, so that the user is not asked again.
    unfinished_removals: BTreeSet<String>,
    resolved: usize,
}

impl Review {
    pub(crate) fn begin(&mut self, _root:&std::path::Path, state: &std::path::Path, observer: Option<&crate::observer::Observer>) {
        // A failed desktop pipe keeps interactive review active: switching to
        // the ordinary unattended policy here could resolve items without a
        // live approval. live() below separately requires a connected pipe.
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
        self.local_retained_decision = self.control.local_retained.take();
        self.conflicts.clear();
        self.absent = Request::default();
        self.local_retained_items.clear();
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
        !self.control.batch.is_empty()
            || !self.control.missing.offered.targets.is_empty()
            || !self.control.local_retained.offered.is_empty()
    }

    pub(crate) fn local_retained(
        &mut self,
        path: &str,
        info: LocalRetainedInfo,
    ) -> Result<LocalRetainedChoice> {
        anyhow::ensure!(
            self.active() && crate::model::valid_path(path),
            "invalid local retained directory review"
        );
        if let Some(choice) = self
            .local_retained_decision
            .choices
            .get(path)
            .copied()
            .filter(|&c| {
                self.local_retained_decision.prior.get(path) == Some(&info)
                    && self.live()
                    && (c != LocalRetainedChoice::RecycleLocal || info.blocked.is_empty())
            })
        {
            return Ok(choice);
        }
        anyhow::ensure!(
            self.local_retained_items.len() < MAX_ROWS,
            "too many retained local directories to review"
        );
        self.local_retained_items.insert(path.to_owned(), info);
        Ok(LocalRetainedChoice::Hold)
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

    pub(crate) fn take_unfinished_removals(&mut self) -> BTreeSet<String> {
        std::mem::take(&mut self.unfinished_removals)
    }
    pub(crate) fn keep_unfinished_removals(&mut self, paths: BTreeSet<String>) {
        self.unfinished_removals = paths;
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
        data["retained_local_directories"] = self.local_retained_items.len().into();
        data["file_conflicts"] = self.conflicts.len().into();
        data["resolved_file_conflicts"] = self.resolved.into();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for (path, item) in self.absent.targets.iter().take(20) {
            use sync_protocol::ItemKind;
            let (action, kind) = if item.file {
                ("retained-remote-file", ItemKind::File)
            } else {
                ("retained-remote-dir", ItemKind::Dir)
            };
            sync_protocol::emit_activity(path, action, kind, 0, now);
        }
        for path in self.local_retained_items.keys().take(20) {
            sync_protocol::emit_activity(path, "retained-local-dir", sync_protocol::ItemKind::Dir, 0, now);
            #[cfg(windows)]
            crate::cloud::shell_feedback_status(
                &self.root.join(path.replace('/', "\\")),
                crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Conflict),
            );
        }
        sync_protocol::emit_sync_summary(files, bytes, Some(&data));
        #[cfg(windows)]
        if self.active(){
            self.issue_tree.project(
                &self.root,
                self.conflicts
                    .keys()
                    .chain(self.local_retained_items.keys())
                    .map(|path| (path.as_str(), false)),
                true,
            );
        }
        self.control.publish(std::mem::take(&mut self.conflicts));
        self.control
            .missing
            .publish(std::mem::take(&mut self.absent));
        self.control
            .local_retained
            .publish(std::mem::take(&mut self.local_retained_items));
        self.decision = Decision::default();
        self.requested = Request::default();
        self.local_retained_decision = LocalRetainedDecision::default();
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
    fn desktop_offer_pages_preserve_terminal_page_and_row_order() {
        for count in [0usize, 1, 63, 64, 65, 128, 129] {
            let mut pages = Vec::new();
            offer_pages((0..count).map(|row| serde_json::json!({"row": row})),
                |offset, terminal, items| pages.push((offset, terminal, items.to_vec())));
            let expected_pages = count.max(1).div_ceil(PAGE);
            assert_eq!(pages.len(), expected_pages, "count={count}");
            let mut offset = 0;
            for (i, (start, terminal, items)) in pages.iter().enumerate() {
                assert_eq!(*start, offset);
                assert_eq!(*terminal, i + 1 == expected_pages);
                let expected_len = if *terminal { count - offset } else { PAGE };
                assert_eq!(items.len(), expected_len);
                for (j, item) in items.iter().enumerate() {
                    assert_eq!(item, &serde_json::json!({"row": offset + j}));
                }
                offset += items.len();
            }
            assert_eq!(offset, count);
        }
    }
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

    #[test]
    fn local_retained_mask_validates_choices_and_protects_blocked_recycle() -> Result<()> {
        let mut offered = BTreeMap::new();
        offered.insert(
            "a".to_owned(),
            LocalRetainedInfo::capture(&"a", 2, false, "")?,
        );
        offered.insert(
            "b".to_owned(),
            LocalRetainedInfo::capture(&"b", 1, true, "outside-scope")?,
        );
        offered.insert(
            "c".to_owned(),
            LocalRetainedInfo::capture(&"c", 3, false, "")?,
        );
        offered.insert(
            "d".to_owned(),
            LocalRetainedInfo::capture(&"d", 1, false, "")?,
        );
        // 0=Hold, 1=KeepAndUpload, 2=RecycleLocal, 3=ExcludeLocal
        let ok = decode_local_retained_mask(offered.clone(), &[0, 3, 2, 1])?;
        assert!(!ok.choices.contains_key("a"));
        assert_eq!(ok.choices.get("b"), Some(&LocalRetainedChoice::ExcludeLocal));
        assert_eq!(ok.choices.get("c"), Some(&LocalRetainedChoice::RecycleLocal));
        assert_eq!(ok.choices.get("d"), Some(&LocalRetainedChoice::KeepAndUpload));
        // Blocked item cannot be recycled (byte 2 on "b").
        assert!(decode_local_retained_mask(offered.clone(), &[0, 2, 0, 0]).is_err());
        // Invalid byte or wrong length rejected.
        assert!(decode_local_retained_mask(offered.clone(), &[4, 0, 0, 0]).is_err());
        assert!(decode_local_retained_mask(offered, &[0, 1]).is_err());
        Ok(())
    }

    #[test]
    fn review_local_retained_holds_until_matching_live_decision() -> Result<()> {
        let mut session = Review::default();
        session.state = Some("state".into());
        let info = LocalRetainedInfo::capture(&"dir-id", 5, true, "")?;
        assert_eq!(
            session.local_retained("folder/sub", info.clone())?,
            LocalRetainedChoice::Hold
        );
        assert_eq!(session.local_retained_items.len(), 1);
        Ok(())
    }
}
