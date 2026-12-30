//! Reconcile stable Drive objects and local file identities before comparing
//! paths. Uses persisted `startPageToken` + native `changes.list` for
//! steady-state incremental sync, falling back fail-closed to full `files.list`
//! inventory whenever a token is absent/expired, a folder structure changes,
//! or periodic verification is due.
use super::{
    changes::Change, format_rfc3339, http::Client, index::Index, listing::validate_metadata, media,
    valid_id, Item, Record, Scope, Tree,
};
use crate::{
    exclusions::Rules,
    model::{self, Apply, Entries, Entry, Workspace},
    moves,
    reconcile::under,
    sync_protocol::{self, ItemKind},
    sync_runtime::{classify_missing_side, MissingSideAction, ThreeWayDeletePolicy},
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

type Baseline = BTreeMap<String, Record>;

/// Force a full-tree verification scan periodically even when incremental
/// changes succeed cleanly.
const MAX_INCREMENTAL_PASSES: u64 = 64;

/// Apply a Drive v3 `changes.list` batch to the cached remote tree.
/// Returns `None` (triggering fail-closed fallback to full `list_tree`)
/// whenever any change affects folder structure, root identity, ambiguous
/// naming, invalid metadata, or non-file drive state.
fn apply_changes_to_tree(scope: &Scope, mut tree: Tree, changes: Vec<Change>) -> Option<Tree> {
    let mut id_to_path: HashMap<String, String> = tree
        .iter()
        .map(|(p, item)| (item.id.clone(), p.clone()))
        .collect();
    let mut folder_ids: HashSet<String> = tree
        .values()
        .filter(|item| item.folder())
        .map(|item| item.id.clone())
        .collect();
    folder_ids.insert(scope.root_id.clone());
    let mut folded_paths: HashMap<String, String> = tree
        .iter()
        .map(|(p, item)| (p.to_lowercase(), item.id.clone()))
        .collect();

    for change in changes {
        if change.change_type.as_deref().is_some_and(|t| t != "file") {
            return None;
        }
        let file_id = change.file_id.as_deref().filter(|id| valid_id(id))?;
        if file_id == scope.root_id {
            return None;
        }
        let was_in_scope = id_to_path.get(file_id).cloned();

        if change.removed {
            if let Some(old_path) = was_in_scope {
                if tree.get(&old_path).is_some_and(Item::folder) {
                    return None;
                }
                tree.remove(&old_path);
                id_to_path.remove(file_id);
                folded_paths.remove(&old_path.to_lowercase());
            }
            continue;
        }

        let raw = change.file?;
        let raw_parents_in_scope = raw
            .get("parents")
            .and_then(|p| p.as_array())
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .any(|p| folder_ids.contains(p))
            });

        if was_in_scope.is_none() && !raw_parents_in_scope {
            // Unrelated Drive item outside our bound folder scope.
            continue;
        }

        let item: Item = serde_json::from_value(raw).ok()?;
        if item.id != file_id {
            return None;
        }

        let leaving_scope =
            item.trashed || item.drive_id != scope.drive_id || !raw_parents_in_scope;
        if leaving_scope {
            if let Some(old_path) = was_in_scope {
                if tree.get(&old_path).is_some_and(Item::folder) {
                    return None;
                }
                tree.remove(&old_path);
                id_to_path.remove(file_id);
                folded_paths.remove(&old_path.to_lowercase());
            }
            continue;
        }

        if validate_metadata(&item).is_err() || item.parents.len() != 1 {
            return None;
        }

        // Folder metadata-only echo (unchanged name & parent) is safe to update
        // in place; any new, renamed, moved, or type-changed folder falls back
        // fail-closed to a full tree scan (since Drive does not emit changes for
        // pre-existing children of a folder moved into scope).
        if item.folder() {
            let old_path = was_in_scope?;
            let existing = tree.get(&old_path)?;
            if existing.folder()
                && existing.name == item.name
                && existing.parents == item.parents
                && existing.drive_id == item.drive_id
            {
                tree.insert(old_path, item);
                continue;
            }
            return None;
        }
        if was_in_scope
            .as_ref()
            .is_some_and(|p| tree.get(p).is_some_and(Item::folder))
        {
            return None;
        }

        if item.name.contains('/') || !model::valid_path(&item.name) {
            return None;
        }
        let parent_id = &item.parents[0];
        let new_path = if parent_id == &scope.root_id {
            item.name.clone()
        } else {
            let parent_path = id_to_path.get(parent_id)?;
            format!("{parent_path}/{}", item.name)
        };
        if !model::valid_path(&new_path) {
            return None;
        }

        if let Some(old_path) = was_in_scope {
            tree.remove(&old_path);
            folded_paths.remove(&old_path.to_lowercase());
        }
        let folded = new_path.to_lowercase();
        if folded_paths
            .get(&folded)
            .is_some_and(|other| other != &item.id)
        {
            return None;
        }
        id_to_path.insert(item.id.clone(), new_path.clone());
        folded_paths.insert(folded, item.id.clone());
        tree.insert(new_path, item);
    }

    Some(tree)
}

fn load_remote_tree(
    client: &Client,
    scope: &Scope,
    index: &Index,
) -> Result<(Tree, Option<String>, u64)> {
    if let Some((saved_token, inc_passes, cached_tree)) = index.load_change_state()? {
        if inc_passes < MAX_INCREMENTAL_PASSES {
            let root = client.get(&scope.root_id)?;
            ensure!(
                root.folder() && !root.trashed && root.drive_id == scope.drive_id,
                "Google Drive root is unavailable or belongs to a different drive"
            );
            match client.list_changes(scope, &saved_token) {
                Ok(batch) => {
                    if let Some(updated) = apply_changes_to_tree(scope, cached_tree, batch.changes)
                    {
                        return Ok((
                            updated,
                            Some(batch.new_start_page_token),
                            inc_passes + 1,
                        ));
                    }
                }
                Err(_) => {
                    // Expired, invalid, or malformed change cursor: drop stale
                    // state and fall back fail-closed to a full tree scan.
                    let _ = index.clear_change_state();
                }
            }
        }
    }
    // Capture startPageToken BEFORE crawling the tree so no concurrent remote
    // change during list_tree can ever be skipped by the next incremental pass.
    let token_before = client.start_token(scope).ok();
    let remote = client.list_tree(scope)?;
    Ok((remote, token_before, 0))
}

pub(super) fn sync_once(
    client: &Client,
    w: &Workspace,
    scope: &Scope,
    account: &str,
    delete_local: bool,
    delete_remote: bool,
) -> Result<()> {
    let index = Index::open(w, scope, account)?;
    let rules = Rules::read(&w.state)?;
    index.recover_apply(w)?;
    let (remote, next_token, next_inc_passes) = load_remote_tree(client, scope, &index)?;
    let mut pass = Pass {
        w,
        client,
        scope,
        index,
        rules,
        delete_local,
        delete_remote,
        remote,
        local: scan(w)?,
        pending: BTreeMap::new(),
    };
    // Folder moves change all descendant paths. Re-read the durable baseline
    // after each move, so a crash on either side is also an ordinary restart.
    loop {
        let base = pass.index.load()?;
        pass.pending = pass.index.pending()?;
        let paths = pass.names(&base)?;
        if pass.relocate_one(&base)? {
            continue;
        }
        let policy = ThreeWayDeletePolicy {
            delete_remote: pass.delete_remote,
            delete_local: pass.delete_local,
            delete_empty_dirs: true,
        };
        let mut retained = Vec::<String>::new();
        for path in paths {
            if pass.rules.excludes(&path) || retained.iter().any(|p| under(&path, p)) {
                continue;
            }
            let row = base.get(&path);
            if let Some(record) = row.filter(|r| r.remote.folder()) {
                let has_local = pass.local.contains_key(&path);
                let has_remote = pass.remote.contains_key(&path);
                if !has_local || !has_remote {
                    let is_empty_dir = !pass.local.keys().any(|p| p != &path && under(p, &path))
                        && !pass.remote.keys().any(|p| p != &path && under(p, &path))
                        && !base.keys().any(|p| p != &path && under(p, &path));
                    match classify_missing_side(
                        true,
                        has_local,
                        has_remote,
                        true,
                        is_empty_dir,
                        policy,
                    ) {
                        Some(MissingSideAction::ClearBothMissingBaseline) => {
                            pass.index.remove(&path)?;
                            continue;
                        }
                        Some(MissingSideAction::PropagateDelete) => {
                            pass.remove_empty_folder(&path, record)
                                .with_context(|| format!("Google Drive folder delete at {path}"))?;
                            continue;
                        }
                        _ => {
                            // Never derive recursive deletion from a missing non-empty folder,
                            // and never resurrect when deletion propagation is disabled.
                            retained.push(path);
                            continue;
                        }
                    }
                }
            }
            pass.reconcile(&path, row)
                .with_context(|| format!("Google Drive sync at {path}"))?;
        }
        w.verify()?;
        if let Some(token) = next_token {
            pass.index
                .save_change_state(&token, next_inc_passes, &pass.remote)?;
        }
        let (summary_files, summary_bytes) = pass
            .local
            .iter()
            .filter(|(p, e)| !pass.rules.excludes(p) && e.kind == "file")
            .fold((0u64, 0u64), |(f, b), (_, e)| {
                (f + 1, b.saturating_add(e.size))
            });
        sync_protocol::emit_sync_summary(summary_files, summary_bytes, None);
        return Ok(());
    }
}

fn scan(w: &Workspace) -> Result<Entries> {
    w.verify()?;
    let mut entries = Entries::new();
    for entry in walkdir::WalkDir::new(&w.root)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| {
            !e.file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(model::WORK)
        })
    {
        let entry = entry?;
        let path = entry
            .path()
            .strip_prefix(&w.root)?
            .to_str()
            .context("non-UTF8 Google Drive path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        ensure!(
            model::valid_path(&path),
            "unsupported local Google Drive path"
        );
        let md = fs::symlink_metadata(entry.path())?;
        ensure!(
            !md.file_type().is_symlink() && (md.is_file() || md.is_dir()),
            "unsupported link or special file at {path}"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                md.file_attributes() & 0x400 == 0,
                "Google Drive requires ordinary files and directories at {path}"
            );
        }
        let item = w.inspect(&path, None, true)?;
        ensure!(
            item.exists() && !item.file_key.is_empty(),
            "local entry changed during scan"
        );
        entries.insert(path, item);
    }
    w.verify()?;
    Ok(entries)
}

struct Pass<'a> {
    w: &'a Workspace,
    client: &'a Client,
    scope: &'a Scope,
    index: Index,
    rules: Rules,
    delete_local: bool,
    delete_remote: bool,
    local: Entries,
    remote: Tree,
    pending: BTreeMap<String, String>,
}

impl Pass<'_> {
    fn names(&self, base: &Baseline) -> Result<BTreeSet<String>> {
        let mut paths = BTreeSet::new();
        let mut folded = BTreeSet::new();
        for p in self
            .local
            .keys()
            .chain(self.remote.keys())
            .chain(base.keys())
            .chain(self.pending.keys())
        {
            if paths.insert(p.clone()) {
                ensure!(
                    folded.insert(p.to_lowercase()),
                    "Google Drive name collision at {p}"
                );
            }
        }
        for (path, id) in &self.pending {
            ensure!(
                self.remote.get(path).is_none_or(|r| r.id == *id)
                    && !self.remote.iter().any(|(p, r)| r.id == *id && p != path),
                "unresolved Drive creation changed identity or location at {path}"
            );
        }
        for (path, row) in base {
            if row.remote.folder() && !self.rules.excludes(path) {
                ensure!(
                    self.local
                        .get(path)
                        .is_none_or(|v| v.file_key == row.local.file_key)
                        && self.remote.get(path).is_none_or(|v| v.id == row.remote.id),
                    "synchronized folder was replaced at {path}"
                );
            }
        }
        Ok(paths)
    }

    // Resolve every ancestor again by ID before a write. A still-accessible
    // folder may have been moved out of the selected tree since files.list.
    fn parent(&self, path: &str) -> Result<String> {
        let mut at = path;
        let mut parent = None;
        while let Some((prefix, _)) = at.rsplit_once('/') {
            let known = self.remote.get(prefix).context("unknown Drive parent")?;
            let live = self.client.get(&known.id)?;
            ensure!(
                live.folder()
                    && !live.trashed
                    && live.name == known.name
                    && live.parents == known.parents
                    && live.drive_id == self.scope.drive_id,
                "Google Drive parent moved or changed"
            );
            parent.get_or_insert(live.id);
            at = prefix;
        }
        let root = self.client.get(&self.scope.root_id)?;
        ensure!(
            root.folder() && !root.trashed && root.drive_id == self.scope.drive_id,
            "Google Drive root unavailable"
        );
        Ok(parent.unwrap_or(root.id))
    }

    fn check_child(&self, path: &str, expected: Option<&Item>) -> Result<String> {
        let parent = self.parent(path)?;
        let actual = self.client.child(self.scope, &parent, leaf(path))?;
        ensure!(
            match (actual, expected) {
                (None, None) => true,
                (Some(current), Some(item)) => current.same(item),
                _ => false,
            },
            "Google Drive path changed during sync"
        );
        Ok(parent)
    }

    fn apply(
        &self,
        path: &str,
        old: &Entry,
        new: Entry,
        stage: Option<media::DownloadStage>,
    ) -> Result<Entry> {
        // Don't create a restart intent for a stale download or deletion.
        ensure!(
            self.w.inspect(path, None, true)? == *old,
            "local destination changed during Google Drive transfer"
        );
        let apply = Apply {
            path: path.into(),
            old: old.clone(),
            new,
            stage: stage.as_ref().map(|s| s.name.clone()).unwrap_or_default(),
            backup: format!("drive-backup-{}", model::new_id()),
        };
        self.index.set_apply(&apply)?;
        if let Some(mut stage) = stage {
            stage.journaled = true;
        }
        self.index.recover_apply(self.w)?;
        self.w.inspect(path, None, true)
    }

    fn remove_empty_folder(&mut self, path: &str, b: &Record) -> Result<()> {
        let local = self.local.get(path).cloned();
        let remote = self.remote.get(path).cloned();
        match (local, remote) {
            (None, Some(item)) if self.delete_remote => {
                ensure!(
                    item.folder() && b.remote.same(&item),
                    "local folder deletion conflicts with remote change"
                );
                self.check_child(path, Some(&item))?;
                ensure!(
                    !self.w.inspect(path, None, true)?.exists(),
                    "local folder reappeared"
                );
                self.client.trash_empty_folder(self.scope, &item)?;
                let after = self.client.get(&item.id)?;
                ensure!(
                    after.trashed && after.same_content(&item),
                    "Drive folder trash not confirmed"
                );
                self.index.remove(path)?;
                self.remote.remove(path);
                sync_protocol::emit_activity(path, "delete", ItemKind::Dir, 0, now_unix_secs());
            }
            (Some(local), None) if self.delete_local => {
                ensure!(
                    local.kind == "dir"
                        && local.same(&b.local)
                        && local.file_key == b.local.file_key,
                    "remote folder removal conflicts with local change"
                );
                let full = self.w.path(path)?;
                ensure!(
                    fs::read_dir(&full)?.next().transpose()?.is_none(),
                    "refusing to delete non-empty local folder"
                );
                self.check_child(path, None)?;
                let current = self.client.get(&b.remote.id)?;
                ensure!(
                    current.trashed
                        && current.folder()
                        && current.parents == b.remote.parents
                        && current.name == b.remote.name
                        && current.drive_id == self.scope.drive_id,
                    "Drive folder absence is not a confirmed trash event"
                );
                self.apply(path, &local, Entry::default(), None)?;
                self.index.remove(path)?;
                self.local.remove(path);
                sync_protocol::emit_activity(path, "delete", ItemKind::Dir, 0, now_unix_secs());
            }
            _ => {}
        }
        Ok(())
    }

    fn upload(&self, path: &str, local: &Entry, existing: Option<&Item>) -> Result<Item> {
        let snapshot = if local.kind == "file" {
            Some(media::snapshot(self.w, path, local)?)
        } else {
            None
        };
        let id = if let Some(item) = existing {
            item.id.clone()
        } else if let Some(id) = self.pending.get(path) {
            id.clone()
        } else {
            let id = self.client.generate_id()?;
            self.index.reserve(path, &id)?;
            id
        };
        let parent = self.check_child(path, existing)?;
        ensure!(
            self.w.inspect(path, None, true)? == *local,
            "local source changed before upload"
        );
        let result = if let Some((source, hashes)) = snapshot {
            let modified_time = format_rfc3339(local.modified);
            let uploaded = self.client.upload(
                &id,
                &parent,
                leaf(path),
                existing,
                source,
                local.size,
                modified_time.as_deref(),
            )?;
            ensure!(
                hashes.matches(&uploaded),
                "Google Drive upload checksum mismatch"
            );
            uploaded
        } else {
            ensure!(existing.is_none(), "cannot replace Drive folder");
            self.client.create_folder(&id, &parent, leaf(path))?
        };
        self.check_child(path, Some(&result))?;
        if local.kind == "file" {
            sync_protocol::emit_activity(
                path,
                "upload",
                ItemKind::File,
                local.size,
                now_unix_secs(),
            );
        } else {
            sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
        }
        Ok(result)
    }

    fn pull(&self, path: &str, old: &Entry, item: &Item) -> Result<Entry> {
        let (stage, new) = if item.folder() {
            ensure!(
                item.same(&self.client.get(&item.id)?),
                "Google Drive folder changed"
            );
            (None, Entry::directory())
        } else {
            ensure!(
                self.w.inspect(path, Some(old), false)? == *old,
                "local destination changed before Google Drive transfer"
            );
            let (stage, new) = media::download(self.client, self.w, item)?;
            (Some(stage), new)
        };
        self.check_child(path, Some(item))?;
        let local = self.apply(path, old, new.clone(), stage)?;
        ensure!(local.same(&new), "local destination changed after download");
        if item.folder() {
            sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
        } else {
            sync_protocol::emit_activity(
                path,
                "download",
                ItemKind::File,
                local.size,
                now_unix_secs(),
            );
        }
        Ok(local)
    }

    fn reconcile(&mut self, path: &str, base: Option<&Record>) -> Result<()> {
        let mut local = self.local.get(path).cloned().unwrap_or_default();
        let mut remote = self.remote.get(path).cloned();
        if let Some(item) = &remote {
            if item.unsupported() {
                ensure!(
                    !local.exists() && base.is_none(),
                    "unsupported native Google object collides with a synchronized path"
                );
                return Ok(());
            }
            ensure!(
                base.is_none_or(|b| b.remote.id == item.id && b.remote.folder() == item.folder()),
                "Google Drive identity or type changed"
            );
            ensure!(
                !local.exists() || item.folder() == (local.kind == "dir"),
                "file and directory conflict"
            );
        }
        match (local.exists(), remote.as_ref(), base) {
            (false, None, None) => {
                if let Some(id) = self.pending.get(path).cloned() {
                    if !self.client.exists_id(&id)? {
                        self.index.unreserve(path, &id)?;
                        self.pending.remove(path);
                    }
                }
                return Ok(());
            }
            (false, None, Some(_)) => return self.index.remove(path),
            (true, None, None) => remote = Some(self.upload(path, &local, None)?),
            (false, Some(item), None) => local = self.pull(path, &local, item)?,
            (false, Some(item), Some(b)) => {
                ensure!(
                    b.remote.same(item),
                    "local deletion conflicts with remote change"
                );
                if self.delete_remote {
                    self.check_child(path, Some(item))?;
                    ensure!(
                        !self.w.inspect(path, None, true)?.exists(),
                        "local file reappeared"
                    );
                    self.client.trash(item)?;
                    let after = self.client.get(&item.id)?;
                    ensure!(
                        after.trashed && after.same_content(item),
                        "Drive trash not confirmed"
                    );
                    self.index.remove(path)?;
                    self.remote.remove(path);
                    let size = item
                        .size
                        .as_deref()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    sync_protocol::emit_activity(
                        path,
                        "delete",
                        if item.folder() {
                            ItemKind::Dir
                        } else {
                            ItemKind::File
                        },
                        size,
                        now_unix_secs(),
                    );
                }
                return Ok(());
            }
            (true, None, Some(b)) => {
                ensure!(
                    local.same(&b.local),
                    "remote removal conflicts with local change"
                );
                if self.delete_local {
                    ensure!(
                        local.file_key == b.local.file_key,
                        "local object was replaced"
                    );
                    self.check_child(path, None)?;
                    let current = self.client.get(&b.remote.id)?;
                    ensure!(
                        current.trashed
                            && current.same_content(&b.remote)
                            && current.parents == b.remote.parents
                            && current.name == b.remote.name
                            && current.drive_id == self.scope.drive_id,
                        "Drive absence is not a confirmed trash event"
                    );
                    self.apply(path, &local, Entry::default(), None)?;
                    self.index.remove(path)?;
                    self.local.remove(path);
                    sync_protocol::emit_activity(
                        path,
                        "delete",
                        if local.kind == "dir" {
                            ItemKind::Dir
                        } else {
                            ItemKind::File
                        },
                        local.size,
                        now_unix_secs(),
                    );
                }
                return Ok(());
            }
            (true, Some(item), old) => {
                if !item.folder() {
                    let unchanged = old.is_some_and(|b| b.local.same(&local));
                    let same_remote = old.is_some_and(|b| b.remote.same_content(item));
                    if !unchanged || !same_remote {
                        if unchanged {
                            local = self.pull(path, &local, item)?;
                        } else if same_remote && old.is_some_and(|b| b.remote.same(item)) {
                            remote = Some(self.upload(path, &local, Some(item))?);
                        } else {
                            let same = media::hashes(self.w, path, &local)?.matches(item);
                            if !same {
                                let fp = self.w.root.join(path);
                                crate::cloud::shell_sync_status(&fp, crate::cloud::ShellSyncState::Conflict);
                                crate::cloud::notify_sync_result(&fp);
                            }
                            ensure!(same, "content conflict, both versions retained");
                        }
                    }
                }
            }
        }
        let remote = remote.context("missing Google Drive result")?;
        if base.is_none_or(|b| b.local != local || !b.remote.same(&remote)) {
            self.index.put(
                path,
                &Record {
                    local: local.clone(),
                    remote: remote.clone(),
                },
            )?;
        }
        self.local.insert(path.into(), local);
        self.remote.insert(path.into(), remote);
        Ok(())
    }

    fn relocate_one(&mut self, base: &Baseline) -> Result<bool> {
        let by_id: HashMap<_, _> = self
            .remote
            .iter()
            .map(|(p, r)| (r.id.clone(), p.clone()))
            .collect();
        let mut by_key: HashMap<&str, Vec<&String>> = HashMap::new();
        for (p, e) in &self.local {
            by_key.entry(&e.file_key).or_default().push(p);
        }
        for (old, row) in base {
            let remote = by_id.get(&row.remote.id);
            // A rename over another tracked file, swap, or rename followed
            // by reusing the old path must never degrade to upload + trash.
            let local = match by_key.get(row.local.file_key.as_str()).map(Vec::as_slice) {
                Some([path]) if *path != old => {
                    ensure!(
                        !base.contains_key(*path) && !self.local.contains_key(old),
                        "occupied or reused local Drive move path at {old}"
                    );
                    Some(*path)
                }
                Some(paths) if paths.len() > 1 => bail!("ambiguous local Drive move at {old}"),
                _ => self.local.contains_key(old).then_some(old),
            };
            let new = match (local, remote) {
                (Some(a), Some(b)) if a != old || b != old => {
                    ensure!(
                        a == old || b == old || a == b,
                        "conflicting Google Drive moves at {old}"
                    );
                    if a == old {
                        b
                    } else {
                        a
                    }
                }
                (None, Some(p)) | (Some(p), None) if p != old => {
                    bail!("Google Drive removal conflicts with move at {old}")
                }
                _ => continue,
            }
            .clone();
            let from_local = local == Some(old);
            let from_remote = remote == Some(old);
            moves::validate_paths(old, &new)?;
            ensure!(
                !base.contains_key(&new)
                    && !self.pending.keys().any(|path| under(path, &new))
                    && !self.rules.intersects(old)
                    && !self.rules.intersects(&new),
                "Drive move overlaps an existing or excluded path at {old}"
            );
            for path in self
                .local
                .keys()
                .chain(self.remote.keys())
                .chain(base.keys())
            {
                if under(path, old) || under(path, &new) {
                    let suffix = path
                        .strip_prefix(old)
                        .filter(|s| s.is_empty() || s.starts_with('/'))
                        .unwrap_or_else(|| &path[new.len()..]);
                    ensure!(
                        !self.rules.excludes(&format!("{old}{suffix}"))
                            && !self.rules.excludes(&format!("{new}{suffix}")),
                        "Drive move includes an excluded path"
                    );
                }
            }
            let local_path = if from_local { old } else { &new };
            let remote_path = if from_remote { old } else { &new };
            let entry = self.local[local_path].clone();
            let item = self.remote[remote_path].clone();
            ensure!(
                entry.file_key == row.local.file_key
                    && entry.same(&row.local)
                    && item.same_content(&row.remote),
                "Google Drive move conflicts with an edit at {old}"
            );
            ensure!(
                !self.local.contains_key(if from_local { &new } else { old })
                    && !self
                        .remote
                        .contains_key(if from_remote { &new } else { old }),
                "occupied Drive move destination at {new}"
            );
            // A user can create the destination folder and move a file into
            // it between scans. Create only new, unambiguous ancestors first.
            for (i, _) in new.match_indices('/') {
                let parent = &new[..i];
                if !self.local.contains_key(parent) || !self.remote.contains_key(parent) {
                    ensure!(
                        !base.contains_key(parent)
                            && !base.values().any(|b| self
                                .local
                                .get(parent)
                                .is_some_and(|l| l.file_key == b.local.file_key)
                                || self.remote.get(parent).is_some_and(|r| r.id == b.remote.id)),
                        "Drive destination parent also moved"
                    );
                    self.reconcile(parent, None)?;
                }
            }
            self.check_child(remote_path, Some(&item))?;
            ensure!(
                self.w.inspect(local_path, None, true)? == entry,
                "local object changed during move"
            );
            let moved = if from_remote {
                ensure!(row.remote.same(&item), "Drive revision changed before move");
                let parent = self.check_child(&new, None)?;
                let result = self.client.move_item(&item, &parent, leaf(&new))?;
                self.check_child(&new, Some(&result))?;
                result
            } else {
                ensure!(
                    item.same(&self.client.get(&item.id)?),
                    "Drive object changed during move"
                );
                if from_local {
                    moves::rename_no_replace(&self.w.path(old)?, &self.w.path(&new)?)?;
                }
                item
            };
            ensure!(
                self.w.inspect(&new, None, true)? == entry,
                "moved file no longer matches"
            );
            self.index.relocate(old, &new, &moved)?;
            let kind = if entry.kind == "dir" {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            if from_local {
                rekey(&mut self.local, old, &new);
            }
            if from_remote {
                rekey(&mut self.remote, old, &new);
                self.remote.insert(new.clone(), moved);
            }
            sync_protocol::emit_activity(&new, "move", kind, size, now_unix_secs());
            return Ok(true);
        }
        Ok(false)
    }
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap()
}
fn rekey<T>(entries: &mut BTreeMap<String, T>, old: &str, new: &str) {
    let paths = entries
        .keys()
        .filter(|p| under(p, old))
        .cloned()
        .collect::<Vec<_>>();
    for path in paths {
        let value = entries.remove(&path).unwrap();
        entries.insert(format!("{}{}", new, &path[old.len()..]), value);
    }
}
