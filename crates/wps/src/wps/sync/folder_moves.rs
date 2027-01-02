//! A renamed or moved folder keeps its id in the cloud and its file key on
//! this disk. Bring the other side along in one step: nothing is transferred,
//! and whatever else the folder holds stays in it.
use super::*;
use std::collections::HashMap;

struct Moved {
    /// Where both sides had it after the last pass.
    old: String,
    here: String,
    there: String,
}

impl Moved {
    /// The cloud decides when both sides moved it.
    fn target(&self) -> &str {
        if self.there != self.old { &self.there } else { &self.here }
    }
}

enum Outcome {
    Done,
    /// Ordinary planning decides, for example because the new name is taken.
    Left,
    /// Nothing in this folder may change before a later pass has moved it.
    Waiting(anyhow::Error),
}

/// An id that appears twice proves nothing and maps to `None`.
fn places<K: Eq + std::hash::Hash>(items: impl Iterator<Item = (K, String)>) -> HashMap<K, Option<String>> {
    let mut out = HashMap::new();
    for (key, path) in items {
        out.entry(key).and_modify(|place| *place = None).or_insert(Some(path));
    }
    out
}

fn inside(path: &str, folder: &str) -> bool {
    path == folder || is_descendant(path, folder)
}

fn carry<V>(map: &mut BTreeMap<String, V>, from: &str, to: &str) {
    let names: Vec<String> = map.keys().filter(|path| inside(path, from)).cloned().collect();
    let taken: Vec<(String, V)> = names.into_iter().filter_map(|path| map.remove_entry(&path)).collect();
    map.extend(taken.into_iter().map(|(path, value)| (format!("{to}{}", &path[from.len()..]), value)));
}

impl WpsSync {
    /// Runs before files are paired and planned. Returns why a folder has to wait.
    pub(super) fn reconcile_folder_moves(
        &mut self,
        local: &mut BTreeMap<String, Entry>,
        remote: &mut BTreeMap<String, RemoteNode>,
        report: &mut PassReport,
    ) -> Result<Option<anyhow::Error>> {
        let mut waiting = None;
        let (mut left, mut held) = (BTreeSet::new(), BTreeSet::new());
        while let Some(moved) = self.moved_folder(local, remote, &left, &held) {
            match self.follow_folder(&moved, local, remote)? {
                Outcome::Done => continue,
                Outcome::Left => {}
                Outcome::Waiting(error) => {
                    for path in [&moved.old, &moved.here, &moved.there] {
                        held.insert(path.clone());
                        report.hold(path);
                    }
                    waiting.get_or_insert(error);
                }
            }
            left.insert(moved.old);
        }
        Ok(waiting)
    }

    fn moved_folder(
        &self,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        left: &BTreeSet<String>,
        held: &BTreeSet<String>,
    ) -> Option<Moved> {
        let candidates = || self.baseline.iter().filter(|(path, base)| {
            base.kind == "dir" && base.remote_id > 0 && !base.local_file_key.is_empty() && !left.contains(*path)
                && !self.roots.iter().any(|root| root.display == **path)
                && (local.get(*path).is_none_or(|e| e.kind != "dir" || e.file_key != base.local_file_key)
                    || remote.get(*path).is_none_or(|n| (n.group_id, n.id) != (base.group_id, base.remote_id)))
        });
        candidates().next()?;
        let here = places(local.iter().filter(|(_, e)| !e.file_key.is_empty()).map(|(path, e)| (e.file_key.as_str(), path.clone())));
        let there = places(remote.iter().filter(|(_, n)| n.kind == "dir" && !n.is_root).map(|(path, n)| ((n.group_id, n.id), path.clone())));
        // Unix gives the inode number of a deleted folder to the next new one.
        // A file or folder that is still inside proves that it is the same.
        let same = |old: &str, now: &str| {
            let mut known = self.baseline.iter().filter(|(path, base)| is_descendant(path, old) && !base.local_file_key.is_empty()).peekable();
            cfg!(windows) || known.peek().is_none()
                || known.any(|(_, base)| matches!(here.get(base.local_file_key.as_str()), Some(Some(path)) if is_descendant(path, now)))
        };
        let (mut first, mut known) = (None, None);
        for (old, base) in candidates() {
            let (Some(Some(now)), Some(Some(cloud))) = (here.get(base.local_file_key.as_str()), there.get(&(base.group_id, base.remote_id))) else { continue };
            if (now == old && cloud == old) || (now != old && !same(old, now)) {
                continue;
            }
            // A folder inside one that waits must not leave it alone.
            if [old, now, cloud].into_iter().any(|path| held.iter().any(|top| inside(path, top))) {
                continue;
            }
            let moved = Moved { old: old.clone(), here: now.clone(), there: cloud.clone() };
            // Several folders can move in one pass, one of them to the former
            // name of another or into it. Take first what has a free place.
            let to = moved.target();
            let parent = split_parent(to).0;
            let free = (to == old || !self.baseline.contains_key(to))
                && (now == to || (!local.contains_key(to) && local.contains_key(parent)))
                && (cloud == to || (!remote.contains_key(to) && remote.contains_key(parent)));
            if free {
                return Some(moved);
            }
            // An emptied folder can only go after the emptied ones inside it.
            if to != old && self.baseline.contains_key(to) {
                known = Some(moved);
            } else {
                first.get_or_insert(moved);
            }
        }
        known.or(first)
    }

    fn follow_folder(
        &mut self,
        moved: &Moved,
        local: &mut BTreeMap<String, Entry>,
        remote: &mut BTreeMap<String, RemoteNode>,
    ) -> Result<Outcome> {
        let (old, to) = (moved.old.as_str(), moved.target().to_owned());
        let base = self.baseline[old].clone();
        if to != old && self.baseline.keys().any(|path| inside(path, &to) && !inside(path, old)) {
            return self.drop_emptied_folder(moved, &base, local);
        }
        for path in [old, moved.here.as_str(), moved.there.as_str()] {
            let node = remote.get(path).cloned();
            let pending = pending_planner_bookkeeping(&self.db, path, self.baseline.get(path), node.as_ref(), remote, true)?
                || match self.shared_upload_path_clear(path) {
                    Err(e) if e.is::<cloudsync_workspace_state::transfer_intent::PendingTransferOverlap>() => true,
                    result => { result?; false }
                };
            if pending || !self.native_replacement_rename_clear(path, path)? {
                return Ok(Outcome::Waiting(anyhow!("WPS folder rename {old} -> {to} waits for an unfinished transfer in this folder")));
            }
        }
        let cloud_lags = moved.there != to;
        let goal = to;
        let to = if cloud_lags {
            match self.next_place(old, &goal, remote) {
                Some(next) => next,
                None => return Ok(Outcome::Left),
            }
        } else {
            goal.clone()
        };
        if cloud_lags {
            if let Some(outcome) = self.move_folder_in_cloud(moved, &to, &base, local, remote)? {
                return Ok(outcome);
            }
        } else if moved.here != to {
            if local.contains_key(&to) || is_descendant(&to, &moved.here) {
                return Ok(Outcome::Left);
            }
            if let Err(error) = self.move_folder_here(&moved.here, &to, &base) {
                return Ok(Outcome::Waiting(error.context(format!(
                    "WPS folder {} keeps its name for now: it is {to} in the cloud, but cannot be renamed here, for example because another program uses a file in it", moved.here))));
            }
            carry(local, &moved.here, &to);
        }
        self.settle_folder(old, &to, local, &remote[&to], cloud_lags)?;
        if to != goal {
            return Ok(Outcome::Done);
        }
        Self::activity(&to, cloudsync_base::sync_protocol::ENTRY_MOVED, cloudsync_base::sync_protocol::ItemKind::Dir, 0);
        if self.provider.is_some() {
            if let (Ok(from), Ok(now)) = (self.w.path(old), self.w.path(&to)) {
                super::super::explorer_progress::refresh_confirmed_move(&self.w.root, &from, &now);
            }
        }
        Ok(Outcome::Done)
    }

    /// WPS renames and moves with separate requests. Each is a recorded step of
    /// its own, so that a refused second one leaves a known place behind.
    fn next_place(&self, old: &str, goal: &str, remote: &BTreeMap<String, RemoteNode>) -> Option<String> {
        let ((from, was), (parent, name)) = (split_parent(old), split_parent(goal));
        if from == parent || was == name {
            return Some(goal.to_owned());
        }
        [(from, name), (parent, was)].into_iter().map(|(parent, name)| format!("{parent}/{name}"))
            .find(|next| !remote.contains_key(next) && !self.baseline.keys().any(|path| inside(path, next)))
    }

    /// Earlier versions moved the files one by one, kept the emptied folder and
    /// reported it in every pass. It may go once the same cloud folder is known
    /// under its new name; removing a folder fails if anything is left in it.
    fn drop_emptied_folder(&mut self, moved: &Moved, base: &Baseline, local: &mut BTreeMap<String, Entry>) -> Result<Outcome> {
        let old = moved.old.as_str();
        let known = self.baseline.get(&moved.there).is_some_and(|now| now.kind == "dir" && (now.group_id, now.remote_id) == (base.group_id, base.remote_id));
        if !known || moved.here != old || moved.there == old || !local.contains_key(&moved.there)
            || self.baseline.keys().chain(local.keys()).any(|path| is_descendant(path, old)) {
            return Ok(Outcome::Left);
        }
        let path = self.w.path(old)?;
        if !self.is_folder(&path, &base.local_file_key)? || fs::read_dir(&path)?.next().is_some() || fs::remove_dir(&path).is_err() {
            return Ok(Outcome::Left);
        }
        self.remove_baseline(old)?;
        self.baseline.remove(old);
        local.remove(old);
        Self::activity(old, "removed", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
        Ok(Outcome::Done)
    }

    fn is_folder(&self, path: &Path, key: &str) -> Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.is_dir() && !meta.file_type().is_symlink() && model::file_key(path, &meta) == key)
    }

    fn move_folder_here(&self, from: &str, to: &str, base: &Baseline) -> Result<()> {
        let (source, target) = (self.w.path(from)?, self.w.path(to)?);
        self.w.verify()?;
        self.client.check_bound_sync_session()?;
        ensure!(self.is_folder(&source, &base.local_file_key)?, "WPS folder changed since scan: {from}");
        fs::create_dir_all(target.parent().context("WPS folder target has no parent")?)?;
        #[cfg(windows)]
        move_remote_placeholder_noclobber(&source, &target)?;
        #[cfg(not(windows))]
        {
            // A name that differs only in case can already show the same folder.
            ensure!(!target.try_exists()? || self.is_folder(&target, &base.local_file_key)?, "local path appeared since scan: {to}");
            fs::rename(&source, &target)?;
        }
        Ok(())
    }

    /// `None` after the cloud has confirmed the new place.
    fn move_folder_in_cloud(
        &mut self,
        moved: &Moved,
        to: &str,
        base: &Baseline,
        local: &BTreeMap<String, Entry>,
        remote: &mut BTreeMap<String, RemoteNode>,
    ) -> Result<Option<Outcome>> {
        let old = moved.old.as_str();
        let (parent, name) = split_parent(to);
        let source = &remote[old];
        if remote.contains_key(to) || model::is_reserved_dot_segment(name)
            || source.parent_id != base.parent_id || source.remote_name != base.remote_name {
            return Ok(Some(Outcome::Left));
        }
        // A folder moved into a new folder needs that one in the cloud first.
        let mut missing = Vec::new();
        let mut ancestor = parent;
        while !remote.contains_key(ancestor) {
            if ancestor.is_empty() || !local.get(ancestor).is_some_and(|e| e.kind == "dir") {
                return Ok(Some(Outcome::Left));
            }
            missing.push(ancestor.to_owned());
            ancestor = split_parent(ancestor).0;
        }
        for path in missing.into_iter().rev() {
            self.apply_action(Action::CreateRemoteDir { path: path.clone() }, local, remote, || None, &mut ActionEffects::default(), false)?;
            let node = RemoteNode::created(&path, &self.baseline[&path]);
            remote.insert(path, node);
        }
        let parent = &remote[parent];
        if parent.kind != "dir" || parent.group_id != base.group_id {
            return Ok(Some(Outcome::Left));
        }
        let (group, parent) = (parent.group_id, parent.id);
        ensure!(self.is_folder(&self.w.path(&moved.here)?, &base.local_file_key)?, "WPS folder changed since scan: {}", moved.here);
        if let Err(error) = self.reserve_wire_name(group, parent, name, Some(base.remote_id)) {
            return Ok(Some(Outcome::Waiting(error.context(format!("WPS folder rename {old} -> {to}")))));
        }
        let more = to != moved.here;
        #[cfg(feature = "owned-wps-loopback-fixture")]
        {
            let fail = self.take_namespace_fixture_fault(NamespaceFixtureFault::Arm);
            remote_namespace::arm(&mut self.db, old, to, base, group, parent, name, more, fail)?;
        }
        #[cfg(not(feature = "owned-wps-loopback-fixture"))]
        remote_namespace::arm(&mut self.db, old, to, base, group, parent, name, more)?;
        // From here on only an observed result ends the recorded intent.
        let submit = || -> Result<WpsFile> {
            if name != base.remote_name {
                self.client.rename_node_once(group, base.remote_id, name)?;
            } else if parent != base.parent_id {
                self.client.move_node_once(group, base.remote_id, group, parent)?;
            }
            self.confirm_folder(group, parent, base.remote_id, name)
        };
        let file = match submit() {
            Ok(file) => file,
            Err(error) => {
                let error = error.context(format!("rename WPS folder {old} -> {to}"));
                // Never sent or refused is a known result, and the next pass looks
                // at the cloud again before it asks again. After any other
                // failure the cloud may still do it, so the record stays.
                if !wps365_sdk::client::is_namespace_unchanged_error(&error) {
                    return Err(error);
                }
                remote_namespace::clear(&self.db)?;
                return Ok(Some(Outcome::Waiting(error)));
            }
        };
        self.wire_names.retain(|_, id| *id != base.remote_id);
        carry(remote, old, to);
        for (path, node) in remote.iter_mut().filter(|(path, _)| inside(path, to)) {
            node.path = path.clone();
        }
        remote.insert(to.to_owned(), RemoteNode::from_file(to.to_owned(), &file, parent, false));
        Ok(None)
    }

    /// The complete listing of the parent is the only evidence that counts.
    fn folder_at(&self, group: i64, parent: i64, id: i64, name: &str) -> Result<Option<WpsFile>> {
        Ok(self.client.observe_delete_target(group, parent, id, name)?
            .filter(|file| file.id == id && file.fname == name && file.is_folder() && !file.deleted))
    }

    fn confirm_folder(&self, group: i64, parent: i64, id: i64, name: &str) -> Result<WpsFile> {
        for attempt in 0..8u64 {
            if attempt > 0 {
                cloudsync_transfer_io::sleep(Duration::from_millis(150 * attempt.min(4)));
            }
            if let Some(file) = self.folder_at(group, parent, id, name)? {
                return Ok(file);
            }
        }
        bail!("WPS did not confirm the new folder name {name:?}")
    }

    /// An answer was lost after the request was sent. Look whether the cloud
    /// has done it; the request itself is never sent again.
    pub(super) fn settle_observed_folder_move(&mut self) -> Result<()> {
        let Some(moved) = remote_namespace::pending_folder(&self.db)? else { return Ok(()) };
        let Some(file) = self.folder_at(moved.group, moved.parent, moved.id, &moved.name)? else { return Ok(()) };
        if moved.more {
            // The second request starts from the place that is now known.
            let node = RemoteNode::from_file(moved.new.clone(), &file, moved.parent, false);
            return self.settle_folder(&moved.old, &moved.new, &mut BTreeMap::new(), &node, true);
        }
        remote_namespace::clear(&self.db)
    }

    /// The folder is at `to`. Its known state follows, and its online-only
    /// files learn their new path without being opened for reading.
    fn settle_folder(&mut self, old: &str, to: &str, local: &mut BTreeMap<String, Entry>, node: &RemoteNode, armed: bool) -> Result<()> {
        let mut rows = Vec::new();
        for (path, base) in self.baseline.iter().filter(|(path, _)| inside(path, old)).map(|(p, b)| (p.clone(), b.clone())).collect::<Vec<_>>() {
            let new = format!("{to}{}", &path[old.len()..]);
            let mut next = base;
            if path == old {
                let key = std::mem::take(&mut next.local_file_key);
                next = Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver);
                next.local_file_key = key;
                next.local_mtime = local.get(to).map_or(0, |entry| entry.modified);
            } else if let Some(entry) = local.get_mut(&new).filter(|entry| next.local_matches(entry)) {
                if let Some(identity) = self.clean_placeholder(&new, entry) {
                    let identity = WpsIdentity { path: new.clone(), ..identity };
                    self.settle_placeholder_after_move(&new, &identity, entry, &mut next)?;
                }
            }
            rows.push((path, new, next));
        }
        #[cfg(feature = "owned-wps-loopback-fixture")]
        let fail = self.take_namespace_fixture_fault(NamespaceFixtureFault::Settle);
        #[cfg(not(feature = "owned-wps-loopback-fixture"))]
        let fail = false;
        remote_namespace::settle_folder(&mut self.db, &rows, armed, fail)?;
        for (path, _, _) in &rows {
            self.baseline.remove(path);
        }
        self.baseline.extend(rows.into_iter().map(|(_, new, base)| (new, base)));
        Ok(())
    }
}
