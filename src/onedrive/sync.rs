//! Three-way reconciliation. The previous cursor is kept until all effects
//! have confirmed receipts. Replays after interrupted publication compare
//! independently created files by their bytes before considering a conflict.
use super::{
    local::{Entry, Local},
    state::{State, TOKEN_CACHE},
    Drive, Item,
};
use crate::{
    remote_store::Config,
    sync_protocol::{self, ItemKind},
    sync_runtime::{
        classify_missing_side, ControlFiles, MissingSideAction, RetryBackoff, ThreeWayDeletePolicy,
    },
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

type Remote = BTreeMap<String, Item>;
type Files = BTreeMap<String, Entry>;

pub struct Sync {
    state: State,
    drive: Drive,
    local: Local,
    delete_local: bool,
    delete_remote: bool,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn same_content(old: &Item, current: &Item) -> bool {
    old.id == current.id
        && old.size == current.size
        && (old.etag == current.etag || old.ctag.is_some() && old.ctag == current.ctag)
}

fn parent_id<'a>(drive: &'a Drive, remote: &'a Remote, path: &str) -> Result<&'a str> {
    let (parent, _) = split(path);
    if parent.is_empty() {
        return Ok(&drive.root_id);
    }
    Ok(&remote
        .get(parent)
        .filter(|p| p.folder)
        .context("missing OneDrive parent")?
        .id)
}

fn check_paths(local: &Files, remote: &Remote, baseline: &Files) -> Result<()> {
    let mut seen = HashMap::new();
    for (path, folder) in local
        .iter()
        .map(|(p, l)| (p, l.folder))
        .chain(remote.iter().map(|(p, r)| (p, r.folder)))
    {
        ensure!(crate::model::valid_path(path), "invalid OneDrive path");
        if let Some((previous, was_dir)) = seen.insert(path.to_lowercase(), (path, folder)) {
            ensure!(
                previous == path,
                "OneDrive case collision: {previous}, {path}"
            );
            ensure!(
                was_dir == folder,
                "OneDrive file/directory conflict: {path}"
            );
        }
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == folder),
            "OneDrive file type changed: {path}"
        );
    }
    Ok(())
}

/// Pre-move path validation: strictly enforces per-side case uniqueness and
/// type consistency while allowing a verified single-file case-only rename
/// (same remote ID or same local file identity) to converge in the move phase.
fn check_paths_pre_moves(
    local: &Files,
    remote: &Remote,
    baseline: &Files,
    old: &Remote,
    resync_upload: bool,
) -> Result<()> {
    let mut local_lower = HashMap::new();
    for (path, entry) in local {
        ensure!(crate::model::valid_path(path), "invalid OneDrive path");
        ensure!(
            local_lower.insert(path.to_lowercase(), path).is_none(),
            "OneDrive local case collision: {path}"
        );
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == entry.folder),
            "OneDrive file type changed: {path}"
        );
    }
    let mut remote_lower = HashSet::new();
    for (path, item) in remote {
        ensure!(crate::model::valid_path(path), "invalid OneDrive path");
        ensure!(
            remote_lower.insert(path.to_lowercase()),
            "OneDrive remote case collision: {path}"
        );
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == item.folder),
            "OneDrive file type changed: {path}"
        );
        if let Some(&lp) = local_lower.get(&path.to_lowercase()) {
            let le = &local[lp];
            ensure!(
                le.folder == item.folder,
                "OneDrive file/directory conflict: {path}"
            );
            if lp != path {
                let remote_case_rename = !le.folder
                    && !remote.contains_key(lp)
                    && old.get(lp).is_some_and(|o| o.id == item.id);
                let local_case_rename = !resync_upload
                    && !le.folder
                    && !local.contains_key(path)
                    && baseline
                        .get(path)
                        .is_some_and(|b| b.local_id == le.local_id && *b == *le)
                    && old
                        .get(path)
                        .is_some_and(|o| o.id == item.id && o.etag == item.etag);
                ensure!(
                    remote_case_rename || local_case_rename,
                    "OneDrive case collision: {lp}, {path}"
                );
            }
        }
    }
    Ok(())
}

impl Sync {
    pub fn open(root: &Path, state: &Path, config: &Config, initialize: bool) -> Result<Self> {
        Self::with_drive(root, state, Drive::open(config)?, initialize)
    }

    pub fn with_drive(root: &Path, state: &Path, drive: Drive, initialize: bool) -> Result<Self> {
        let state = State::open(root, state, &drive, initialize)?;
        drive.attach_token_cache(state.workspace.state.join(TOKEN_CACHE));
        let local = Local::open(&state.workspace.root)?;
        Ok(Self {
            state,
            drive,
            local,
            delete_local: false,
            delete_remote: false,
        })
    }

    pub fn set_deletions(&mut self, local: bool, remote: bool) {
        self.delete_local = local;
        self.delete_remote = remote;
    }

    fn has_local_change_for_scan(&self, scan: crate::observer::Scan) -> bool {
        use crate::observer::Scan;
        match scan {
            Scan::Unchanged => false,
            Scan::Full(_) => true,
            Scan::Paths(paths) => {
                let Ok(rules) = crate::exclusions::Rules::read(&self.state.workspace.state) else {
                    return true;
                };
                for (path, _) in paths {
                    if rules.excludes(&path) {
                        continue;
                    }
                    let Ok(full) = self.state.workspace.path(&path) else { return true; };
                    match std::fs::symlink_metadata(&full) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if self.state.baseline.contains_key(&path) {
                                return true;
                            }
                        }
                        Err(_) => return true,
                        Ok(meta) => {
                            let Some(base) = self.state.baseline.get(&path) else { return true; };
                            if meta.is_dir() != base.folder {
                                return true;
                            }
                            if !meta.is_dir() {
                                if meta.len() != base.size {
                                    return true;
                                }
                                let Ok(inspected) = self.state.workspace.inspect(&path, None, true) else {
                                    return true;
                                };
                                if inspected.hash != base.hash || inspected.size != base.size {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
        }
    }

    pub fn run(&mut self, once: bool, interval: u64) -> Result<()> {
        use std::time::{Duration, Instant};
        ensure!(
            (1..=86400).contains(&interval),
            "OneDrive interval must be 1..86400 seconds"
        );
        let (local_tx, local_rx) = std::sync::mpsc::sync_channel(1);
        let observer = if once {
            None
        } else {
            match crate::observer::Observer::start(&self.state.workspace.root, move || {
                let _ = local_tx.try_send(());
            }) {
                Ok(o) => Some(o),
                Err(error) => {
                    eprintln!("OneDrive local filesystem watcher unavailable ({error:#}); using interval polling");
                    None
                }
            }
        };
        let controls = ControlFiles::new(&self.state.workspace.state);
        let mut backoff = RetryBackoff::new(Duration::from_secs(300));
        let mut paused = false;
        let mut last_error = false;
        loop {
            self.state.workspace.verify()?;
            if controls.take_stop()? {
                ensure!(!once, "OneDrive stopped before the requested pass");
                return Ok(());
            }
            let active = controls.pause_active()?;
            ensure!(!once || !active, "OneDrive sync is paused");
            if paused != active {
                paused = active;
                sync_protocol::emit_sync_paused(paused);
            }
            if !paused {
                controls.take_sync(false)?;
                while local_rx.try_recv().is_ok() {}
                if let Some(obs) = &observer {
                    let _ = obs.take(false);
                }
                sync_protocol::emit_sync_start();
                match self.sync_once() {
                    Ok(()) => {
                        last_error = false;
                        backoff.record_ok();
                        sync_protocol::emit_sync_ok();
                    }
                    Err(e) if once => return Err(e),
                    Err(e) => {
                        last_error = true;
                        backoff.record_err();
                        sync_protocol::emit_sync_error(&format!("{e:#}"));
                    }
                }
            }
            if once {
                return Ok(());
            }
            let wait_budget = if paused {
                Duration::from_secs(interval)
            } else {
                backoff.next_wait(Duration::from_secs(interval))
            };
            let start = Instant::now();
            while start.elapsed() < wait_budget
                && !controls.stop_pending()?
                && (paused || !controls.sync_pending()?)
                && controls.pause_active()? == paused
            {
                let signaled = local_rx.recv_timeout(Duration::from_millis(250)).is_ok();
                if signaled && !paused && (!last_error || start.elapsed() >= Duration::from_secs(2))
                {
                    while local_rx.try_recv().is_ok() {}
                    crate::observer::debounce_wakeup(
                        &local_rx,
                        crate::observer::LOCAL_DEBOUNCE,
                        crate::observer::LOCAL_DEBOUNCE_MAX,
                        || {
                            controls.stop_pending().unwrap_or(true)
                                || controls.sync_pending().unwrap_or(false)
                                || controls.pause_active().unwrap_or(true) != paused
                        },
                    );
                    let scan = observer
                        .as_ref()
                        .map(|obs| obs.take(false))
                        .unwrap_or(crate::observer::Scan::Unchanged);
                    if self.has_local_change_for_scan(scan) {
                        break;
                    }
                }
            }
        }
    }

    pub fn sync_once(&mut self) -> Result<()> {
        self.state.workspace.verify()?;
        let rules = crate::exclusions::Rules::read(&self.state.workspace.state)?;
        let prior = self.state.snapshot.as_ref();
        let mut snapshot = self.drive.delta(prior)?;
        let mut remote = snapshot.paths(&self.drive.root_id)?;
        let mut old = prior
            .map(|s| s.paths(&self.drive.root_id))
            .transpose()?
            .unwrap_or_default();
        let mut local = self.local.scan_included(&rules)?;
        // An unmounted volume can leave an empty directory at the same path.
        // Check the committed identities before a resync can clear the baseline.
        for (path, tracked) in self.state.baseline.iter().filter(|(_, e)| e.folder) {
            if let Some(entry) = local.get(path).filter(|e| e.folder) {
                ensure!(
                    entry.local_id == tracked.local_id,
                    "OneDrive tracked directory was replaced: {path}"
                );
            }
        }
        let mut baseline = self.state.baseline.clone();
        if snapshot.resync_upload {
            // Graph requests that all divergent local copies be preserved,
            // even those equal to the previously committed baseline.
            old.clear();
            baseline.clear();
        }
        baseline.retain(|path, _| !rules.excludes(path));
        old.retain(|path, _| baseline.contains_key(path));
        let mut ignored = Vec::new();
        remote.retain(|path, item| {
            if rules.excludes(path) {
                ignored.push((path.clone(), item.clone()));
                false
            } else {
                true
            }
        });
        let ignored_ids: HashSet<_> = ignored.iter().map(|(_, item)| item.id.as_str()).collect();
        ensure!(!old.values().any(|item|ignored_ids.contains(item.id.as_str())),
            "OneDrive item moved into an excluded path. Review both paths and adjust exclusions before resuming");
        check_paths_pre_moves(&local, &remote, &baseline, &old, snapshot.resync_upload)?;

        // First create the destination of any remote moves. Children of
        // renamed folders need no individual change records from Graph.
        let by_id: HashMap<_, _> = remote
            .iter()
            .map(|(p, r)| (r.id.as_str(), p.as_str()))
            .collect();
        let local_lower: HashSet<String> = local.keys().map(|p| p.to_lowercase()).collect();
        let mut moves = Vec::new();
        let mut moved_dirs = HashSet::new();
        for (from, item) in &old {
            let Some(&to) = by_id.get(item.id.as_str()) else {
                continue;
            };
            let to_lower = to.to_lowercase();
            let same_case_slot = from.to_lowercase() == to_lower;
            if from == to
                || remote.contains_key(from)
                || baseline.contains_key(to)
                || local.contains_key(to)
                || (!same_case_slot && local_lower.contains(&to_lower))
            {
                continue;
            }
            if item.folder {
                moved_dirs.insert(from.clone());
            } else if local.contains_key(from) {
                moves.push((from.clone(), to.to_owned()));
            }
        }
        let mut required = HashSet::new();
        for (_, to) in &moves {
            let mut p = split(to).0;
            while !p.is_empty() {
                required.insert(p.to_owned());
                p = split(p).0;
            }
        }
        for (path, item) in &remote {
            if item.folder && !local.contains_key(path) && required.contains(path) {
                local.insert(path.clone(), self.local.mkdir(path)?);
                sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
            }
        }
        for (from, to) in moves {
            let entry = local
                .remove(&from)
                .context("missing OneDrive rename source")?;
            let kind = if entry.folder {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            self.local.rename(&from, &to, &entry)?;
            local.insert(to.clone(), entry);
            sync_protocol::emit_activity(&to, "move", kind, size, now_unix_secs());
            if let Some(prior) = baseline.remove(&from) {
                baseline.insert(to.clone(), prior);
            }
            if let Some(prior) = old.remove(&from) {
                old.insert(to, prior);
            }
        }
        drop(by_id);

        // Keep the remote identity (and version history) when the same
        // filesystem object has moved. Equal bytes alone are insufficient.
        if !snapshot.resync_upload {
            let mut protected = HashSet::new();
            for (path, _) in &ignored {
                let mut parent = split(path).0;
                while !parent.is_empty() && protected.insert(parent.to_owned()) {
                    parent = split(parent).0;
                }
            }
            self.local_moves(
                &local,
                &mut remote,
                &mut old,
                &mut baseline,
                &protected,
                &rules,
            )?;
        }
        check_paths(&local, &remote, &baseline)?;

        let paths: BTreeSet<_> = local
            .keys()
            .chain(remote.keys())
            .chain(baseline.keys())
            .cloned()
            .collect();
        let policy = ThreeWayDeletePolicy {
            delete_remote: self.delete_remote,
            delete_local: self.delete_local,
            delete_empty_dirs: true,
        };
        let mut retire = HashSet::new();
        let mut recycle = HashSet::new();
        let mut retain_local_missing = HashSet::new();
        let mut retain_remote_missing = HashSet::new();
        let mut need_local = HashSet::new();
        let mut need_remote = HashSet::new();
        // A directory may disappear only if every descendant also disappears.
        // A concurrent addition or edit keeps its ancestors alive.
        for path in paths.iter().rev() {
            let l = local.get(path);
            let r = remote.get(path);
            let prev = baseline.get(path);
            let cloud = old.get(path);
            let folder = l.is_some_and(|e| e.folder)
                || r.is_some_and(|e| e.folder)
                || prev.is_some_and(|e| e.folder);
            if l.is_none() && r.is_none() {
                if let Some(MissingSideAction::ClearBothMissingBaseline) = classify_missing_side(
                    prev.is_some(),
                    false,
                    false,
                    folder,
                    true,
                    policy,
                ) {
                    continue;
                }
            }
            if !snapshot.resync_upload {
                if l.is_some() && l == prev && r.is_none() {
                    if !required.contains(path) && moved_dirs.contains(path) {
                        retire.insert(path.clone());
                        continue;
                    }
                    match classify_missing_side(
                        true,
                        true,
                        false,
                        folder,
                        !required.contains(path),
                        policy,
                    ) {
                        Some(MissingSideAction::PropagateDelete) => {
                            retire.insert(path.clone());
                            continue;
                        }
                        Some(MissingSideAction::RetainBaselineNoResurrect)
                            if !folder || !need_remote.contains(path) =>
                        {
                            retain_remote_missing.insert(path.clone());
                            required.insert(split(path).0.to_owned());
                            continue;
                        }
                        _ => {}
                    }
                }
                if l.is_none()
                    && r.is_some()
                    && prev.is_some()
                    && cloud
                        .zip(r)
                        .is_some_and(|(a, b)| a.id == b.id && (folder || a.etag == b.etag))
                {
                    match classify_missing_side(
                        true,
                        false,
                        true,
                        folder,
                        !required.contains(path),
                        policy,
                    ) {
                        Some(MissingSideAction::PropagateDelete) => {
                            recycle.insert(path.clone());
                            continue;
                        }
                        Some(MissingSideAction::RetainBaselineNoResurrect)
                            if !folder || !need_local.contains(path) =>
                        {
                            retain_local_missing.insert(path.clone());
                            required.insert(split(path).0.to_owned());
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            required.insert(split(path).0.to_owned());
            if l.is_some() {
                need_remote.insert(split(path).0.to_owned());
            }
            if r.is_some() {
                need_local.insert(split(path).0.to_owned());
            }
        }
        let mut next = Files::new();
        let mut persisted_retained_remote_missing = BTreeSet::new();
        for path in &paths {
            if retire.contains(path) || recycle.contains(path) {
                continue;
            }
            let l = local.get(path);
            let r = remote.get(path);
            if l.is_none() && r.is_none() {
                // Both sides deleted: baseline row cleared.
                continue;
            }
            if retain_local_missing.contains(path) {
                if let Some(prev) = baseline.get(path) {
                    next.insert(path.clone(), prev.clone());
                }
                continue;
            }
            if retain_remote_missing.contains(path) {
                if let Some(prev) = baseline.get(path) {
                    next.insert(path.clone(), prev.clone());
                    persisted_retained_remote_missing.insert(path.clone());
                }
                continue;
            }
            if l.is_some_and(|v| v.folder) || r.is_some_and(|v| v.folder) {
                let directory = match l {
                    Some(d) => d.clone(),
                    None => {
                        let d = self.local.mkdir(path)?;
                        sync_protocol::emit_activity(
                            path,
                            "create",
                            ItemKind::Dir,
                            0,
                            now_unix_secs(),
                        );
                        d
                    }
                };
                if r.is_none() {
                    let folder = self.drive.mkdir(path)?;
                    ensure!(
                        folder.parent_id == parent_id(&self.drive, &remote, path)?,
                        "OneDrive folder parent changed"
                    );
                    remote.insert(path.clone(), folder);
                    sync_protocol::emit_activity(
                        path,
                        "create",
                        ItemKind::Dir,
                        0,
                        now_unix_secs(),
                    );
                }
                next.insert(path.clone(), directory);
                continue;
            }

            let previous = baseline.get(path);
            let unchanged = r
                .zip(old.get(path))
                .is_some_and(|(new, old)| same_content(old, new));
            let entry = match (l, r) {
                (Some(entry), Some(_)) if unchanged && Some(entry) == previous => entry.clone(),
                (Some(entry), _) if r.is_none() || unchanged => {
                    let mut source = self.local.stage(path, entry)?;
                    let item = self
                        .drive
                        .upload(
                            parent_id(&self.drive, &remote, path)?,
                            split(path).1,
                            r,
                            &mut source,
                        )
                        .with_context(|| format!("upload {path}"))?;
                    remote.insert(path.clone(), item);
                    sync_protocol::emit_activity(
                        path,
                        "upload",
                        ItemKind::File,
                        entry.size,
                        now_unix_secs(),
                    );
                    entry.clone()
                }
                (Some(entry), Some(item)) if Some(entry) != previous => {
                    let merged = self.merge(path, entry, item)?;
                    sync_protocol::emit_activity(
                        path,
                        "download",
                        ItemKind::File,
                        merged.size,
                        now_unix_secs(),
                    );
                    merged
                }
                (_, Some(item)) => {
                    let received = self
                        .local
                        .receive(
                            path,
                            l,
                            (item.modified != 0).then_some(item.modified),
                            |out| self.drive.download(item, 0, item.size, out),
                        )
                        .with_context(|| format!("download {path}"))?;
                    sync_protocol::emit_activity(
                        path,
                        "download",
                        ItemKind::File,
                        received.size,
                        now_unix_secs(),
                    );
                    received
                }
                (_, None) => unreachable!("local-only paths are uploaded above"),
            };
            next.insert(path.clone(), entry);
        }

        for path in paths.iter().rev() {
            if retire.contains(path) {
                let entry = &local[path];
                self.local.retire(path, entry)?;
                sync_protocol::emit_activity(
                    path,
                    "delete",
                    if entry.folder {
                        ItemKind::Dir
                    } else {
                        ItemKind::File
                    },
                    entry.size,
                    now_unix_secs(),
                );
            } else if recycle.contains(path) {
                let item = &remote[path];
                let kind = if item.folder {
                    ItemKind::Dir
                } else {
                    ItemKind::File
                };
                let size = item.size;
                if item.folder {
                    // Removing children can change their parent's eTag.
                    let fresh = self
                        .drive
                        .get(&item.id)?
                        .context("OneDrive folder disappeared")?;
                    ensure!(
                        fresh.folder
                            && fresh.parent_id == item.parent_id
                            && fresh.name == item.name,
                        "OneDrive folder changed during sync"
                    );
                    self.drive.delete(&fresh)?;
                } else {
                    self.drive.delete(item)?;
                }
                remote.remove(path);
                sync_protocol::emit_activity(path, "delete", kind, size, now_unix_secs());
            }
        }
        // Fold our confirmed writes into the snapshot without advancing past
        // concurrent changes. The next delta also includes our own writes.
        snapshot.items = remote
            .into_values()
            .chain(ignored.into_iter().map(|(_, item)| item))
            .map(|item| (item.id.clone(), item))
            .collect();
        snapshot.resync_upload = false;
        snapshot.retained_remote_missing = persisted_retained_remote_missing;
        let (summary_files, summary_bytes) = next
            .values()
            .filter(|e| !e.folder)
            .fold((0u64, 0u64), |(f, b), e| (f + 1, b.saturating_add(e.size)));
        self.state.commit(snapshot, next)?;
        sync_protocol::emit_sync_summary(summary_files, summary_bytes, None);
        Ok(())
    }

    fn local_moves(
        &self,
        local: &Files,
        remote: &mut Remote,
        old: &mut Remote,
        baseline: &mut Files,
        protected: &HashSet<String>,
        rules: &crate::exclusions::Rules,
    ) -> Result<()> {
        let mut added = HashMap::new();
        for (path, l) in local {
            if !baseline.contains_key(path) && !remote.contains_key(path) {
                ensure!(
                    added.insert(&l.local_id, path).is_none(),
                    "duplicate OneDrive local identity"
                );
            }
        }
        let mut moves = Vec::new();
        for (from, b) in baseline.iter() {
            let Some(&to) = added.get(&b.local_id) else {
                continue;
            };
            if !local.contains_key(from)
                && !protected.contains(from)
                && local[to] == *b
                && remote
                    .get(from)
                    .zip(old.get(from))
                    .is_some_and(|(r, o)| r.id == o.id && (r.folder || r.etag == o.etag))
            {
                moves.push((from.clone(), to.clone()));
            }
        }
        for (from, to) in moves {
            let (parent, name) = split(&to);
            // Moving a directory already carried its unchanged descendants.
            if !remote.contains_key(&from)
                || remote.contains_key(&to)
                || (!parent.is_empty() && !remote.contains_key(parent))
            {
                continue;
            }
            if local[&to].folder {
                let prefix = format!("{from}/");
                for (path, _) in remote
                    .range(prefix.clone()..)
                    .take_while(|(p, _)| p.starts_with(&prefix))
                {
                    ensure!(
                        !rules.excludes(&format!("{to}{}", &path[from.len()..])),
                        "OneDrive directory move crosses an exclusion. Review exclusions for {to}"
                    );
                }
                ensure!(
                    self.local.directory(&to)? == local[&to],
                    "local directory changed before move"
                );
            } else {
                self.local.verify_file(&to, &local[&to])?;
            }
            let (item, verify) =
                self.drive
                    .move_item(&remote[&from], parent_id(&self.drive, remote, &to)?, name)?;
            if verify && !item.folder {
                let mut digest = blake3::Hasher::new();
                self.drive.download(&item, 0, item.size, &mut digest)?;
                ensure!(
                    digest.finalize().to_hex().as_str() == local[&to].hash,
                    "OneDrive moved file changed"
                );
            }
            if item.folder {
                reparent(remote, &from, &to)?;
                reparent(old, &from, &to)?;
                reparent(baseline, &from, &to)?;
            }
            remote.remove(&from);
            remote.insert(to.clone(), item.clone());
            old.remove(&from);
            old.insert(to.clone(), item);
            let entry = baseline.remove(&from).context("missing rename baseline")?;
            let kind = if entry.folder {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            baseline.insert(to.clone(), entry);
            sync_protocol::emit_activity(&to, "move", kind, size, now_unix_secs());
        }
        Ok(())
    }

    fn merge(&self, path: &str, entry: &Entry, item: &Item) -> Result<Entry> {
        let (parent, name) = split(path);
        let prefix = if parent.is_empty() {
            String::new()
        } else {
            format!("{parent}/")
        };
        let conflict = format!(
            "{prefix}{} (OneDrive conflict {})",
            name.chars().take(90).collect::<String>(),
            crate::model::new_id()
        );
        self.local.receive_conflict(
            path,
            entry,
            &conflict,
            (item.modified != 0).then_some(item.modified),
            |out| self.drive.download(item, 0, item.size, out),
        )
    }
}

fn reparent<T>(entries: &mut BTreeMap<String, T>, from: &str, to: &str) -> Result<()> {
    let prefix = format!("{from}/");
    let children: Vec<_> = entries
        .range(prefix.clone()..)
        .take_while(|(path, _)| path.starts_with(&prefix))
        .map(|(path, _)| path.clone())
        .collect();
    for child in children {
        let new = format!("{to}{}", &child[from.len()..]);
        let entry = entries.remove(&child).context("missing moved child")?;
        ensure!(
            entries.insert(new, entry).is_none(),
            "OneDrive move collision"
        );
    }
    Ok(())
}
