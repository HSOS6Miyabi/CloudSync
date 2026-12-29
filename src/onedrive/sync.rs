//! Three-way reconciliation. The previous cursor is kept until all effects
//! have confirmed receipts. Replays after interrupted publication compare
//! independently created files by their bytes before considering a conflict.
use super::{
    local::{Entry, Local},
    state::State,
    Drive, Item,
};
use crate::remote_store::Config;
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
};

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

    pub fn run(&mut self, once: bool, interval: u64) -> Result<()> {
        use std::time::{Duration, Instant};
        ensure!(
            (1..=86400).contains(&interval),
            "OneDrive interval must be 1..86400 seconds"
        );
        let state = &self.state.workspace.state;
        let stop = state.join("stop.request");
        let wake = state.join("sync.request");
        let pause = state.join("pause.request");
        let mut paused = false;
        loop {
            self.state.workspace.verify()?;
            if crate::client::take_sync_request(&stop, false)? {
                ensure!(!once, "OneDrive stopped before the requested pass");
                return Ok(());
            }
            let active = crate::client::pause_active(&pause)?;
            ensure!(!once || !active, "OneDrive sync is paused");
            if paused != active {
                paused = active;
                println!(
                    "{}",
                    if paused {
                        "SYNC PAUSED"
                    } else {
                        "SYNC RESUMED"
                    }
                );
            }
            if !paused {
                crate::client::take_sync_request(&wake, false)?;
                println!("SYNC START");
                match self.sync_once() {
                    Ok(()) => println!("SYNC OK"),
                    Err(e) if once => return Err(e),
                    Err(e) => eprintln!("SYNC ERROR: {e:#}"),
                }
            }
            if once {
                return Ok(());
            }
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(interval)
                && !stop.try_exists()?
                && (paused || !wake.try_exists()?)
                && crate::client::pause_active(&pause)? == paused
            {
                std::thread::sleep(Duration::from_millis(250));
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
            }
        }
        for (from, to) in moves {
            let entry = local
                .remove(&from)
                .context("missing OneDrive rename source")?;
            self.local.rename(&from, &to, &entry)?;
            local.insert(to.clone(), entry);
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

        let paths: BTreeSet<_> = local.keys().chain(remote.keys()).cloned().collect();
        let mut retire = HashSet::new();
        let mut recycle = HashSet::new();
        // A directory may disappear only if every descendant also disappears.
        // A concurrent addition or edit keeps its ancestors alive.
        for path in paths.iter().rev() {
            let l = local.get(path);
            let r = remote.get(path);
            let prev = baseline.get(path);
            let cloud = old.get(path);
            let folder = l.is_some_and(|e| e.folder) || r.is_some_and(|e| e.folder);
            if !required.contains(path) && !snapshot.resync_upload {
                if l.is_some()
                    && l == prev
                    && r.is_none()
                    && (self.delete_local || moved_dirs.contains(path))
                {
                    retire.insert(path.clone());
                    continue;
                }
                if l.is_none()
                    && self.delete_remote
                    && prev.is_some()
                    && cloud
                        .zip(r)
                        .is_some_and(|(a, b)| a.id == b.id && (folder || a.etag == b.etag))
                {
                    recycle.insert(path.clone());
                    continue;
                }
            }
            required.insert(split(path).0.to_owned());
        }
        let mut next = Files::new();
        for path in &paths {
            if retire.contains(path) || recycle.contains(path) {
                continue;
            }
            let l = local.get(path);
            let r = remote.get(path);
            if l.is_some_and(|v| v.folder) || r.is_some_and(|v| v.folder) {
                let directory = match l {
                    Some(d) => d.clone(),
                    None => self.local.mkdir(path)?,
                };
                if r.is_none() {
                    let folder = self.drive.mkdir(path)?;
                    ensure!(
                        folder.parent_id == parent_id(&self.drive, &remote, path)?,
                        "OneDrive folder parent changed"
                    );
                    remote.insert(path.clone(), folder);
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
                    entry.clone()
                }
                (Some(entry), Some(item)) if Some(entry) != previous => {
                    self.merge(path, entry, item)?
                }
                (_, Some(item)) => self
                    .local
                    .receive(
                        path,
                        l,
                        (item.modified != 0).then_some(item.modified),
                        |out| self.drive.download(item, 0, item.size, out),
                    )
                    .with_context(|| format!("download {path}"))?,
                (_, None) => unreachable!("local-only paths are uploaded above"),
            };
            next.insert(path.clone(), entry);
        }

        for path in paths.iter().rev() {
            if retire.contains(path) {
                self.local.retire(path, &local[path])?;
            } else if recycle.contains(path) {
                let item = &remote[path];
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
        self.state.commit(snapshot, next)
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
            baseline.insert(to, entry);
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
