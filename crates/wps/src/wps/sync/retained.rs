//! A missing local name does not say whether the user deleted it, moved
//! it, or lost it while the watcher was offline. Only the live desktop
//! receives a choice. The choice is bound to the reviewed snapshot, never
//! a user-supplied path or a durable permission to issue a cloud mutation.
use super::*;

const RESTORE_KEY: &str = "restore_missing_directories_v1";
pub(super) fn has_active(db:&Connection)->Result<bool>{
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",[RESTORE_KEY],|r|r.get(0))?)
}


#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    group: i64,
    id: i64,
    parent: i64,
    name: String,
    #[serde(default)]
    pub(super) file: bool,
    // Delete capability is memory-only. An interrupted restore cannot
    // acquire it, even if a journal is copied or modified.
    #[serde(skip)]
    review: Option<Review>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Review {
    digest: String,
    children: usize,
    online_only: bool,
    // Empty iff an explicit, reviewed removal may proceed.
    blocked: &'static str,
}

impl Target {
    pub(super) fn from_node(node: &RemoteNode) -> Self {
        Self {
            group: node.group_id,
            id: node.id,
            parent: node.parent_id,
            name: node.remote_name.clone(),
            file: node.kind == "file",
            review: None,
        }
    }

    fn current(&self, node: Option<&RemoteNode>, base: Option<&Baseline>) -> bool {
        self.group > 0
            && self.id > 0
            && self.parent >= 0
            && !self.name.is_empty()
            && base.is_some()
            && node.is_some_and(|n| {
                !n.is_root
                    && n.kind == if self.file { "file" } else { "dir" }
                    && self.group == n.group_id
                    && self.id == n.id
                    && self.parent == n.parent_id
                    && self.name == n.remote_name
            })
    }
}

pub(super) type Targets = BTreeMap<String, Target>;

pub(super) type Request = cloudsync_base::sync_decision::Request<Target>;

impl cloudsync_base::sync_decision::MissingItem for Target {
    const PROVIDER: &'static str = "wps";
    fn file(&self) -> bool {
        self.file
    }
    fn children(&self) -> usize {
        self.review.as_ref().map_or(0, |r| r.children)
    }
    fn online(&self) -> bool {
        self.review.as_ref().is_some_and(|r| r.online_only)
    }
    fn blocked(&self) -> &'static str {
        self.review.as_ref().map_or("protected", |r| r.blocked)
    }
}

impl WpsSync {
    /// The filtered snapshot is sufficient to offer recovery. A cloud
    /// deletion additionally requires an unchanged, fully selected tree
    /// and an independent, unfiltered terminal listing at dispatch time.
    pub(super) fn review_missing(
        &self,
        path: &str,
        remote: &BTreeMap<String, RemoteNode>,
        filtered: &BTreeSet<String>,
        protected: bool,
    ) -> Result<Target> {
        let node = remote
            .get(path)
            .context("WPS missing item not in snapshot")?;
        ensure!(
            !node.is_root && path.contains('/') && model::valid_path(path),
            "WPS missing root cannot be reviewed"
        );
        let mut target = Target::from_node(node);
        let mut digest = blake3::Hasher::new();
        let mut children = 0;
        let mut blocked = "";
        let mut online_only = self.provider.is_some();
        let prefix = format!("{path}/");
        let subtree = remote
            .range(prefix.clone()..)
            .take_while(|(p, _)| p.starts_with(&prefix));
        for (p, n) in std::iter::once((&node.path, node)).chain(subtree) {
            if p != path {
                children += 1;
            }
            if n.kind == "file" && self.placeholder_identity(p, n).is_none() {
                online_only = false;
            }
            let base = self.baseline.get(p);
            if n.is_root
                || n.id <= 0
                || n.group_id != node.group_id
                || n.parent_id < 0
                || n.remote_name != p.rsplit('/').next().unwrap_or("")
                || (n.kind == "file" && n.fver <= 0)
                || !base.is_some_and(|b| {
                    b.parent_id == n.parent_id && b.remote_name == n.remote_name
                        && (matches_base_remote(b, n)
                            // WPS can touch the folder when a child changes.
                            // Require its exact identity and every descendant,
                            // including fresh unfiltered listings at execution.
                            || (n.kind == "dir" && b.kind == "dir"
                                && b.group_id == n.group_id && b.remote_id == n.id))
                })
            {
                blocked = "changed";
            }
            digest.update(&serde_json::to_vec(&(p, n.as_file(), base))?);
        }
        // The remote walk above rejects new and changed children. Also
        // reject a baseline descendant disappearing from the current tree.
        if self.baseline.range(prefix.clone()..).take_while(|(p, _)| p.starts_with(&prefix))
            .any(|(p, _)| !remote.contains_key(p)) {
            blocked = "changed";
        }
        if filtered.contains(path)
            || filtered
                .range(prefix.clone()..)
                .next()
                .is_some_and(|p| p.starts_with(&prefix))
        {
            blocked = "outside-scope";
        }
        if protected {
            blocked = "protected";
        }
        target.review = Some(Review {
            digest: digest.finalize().to_hex().to_string(),
            children,
            online_only,
            blocked,
        });
        Ok(target)
    }

    /// A live event or a selection from the current reviewed list
    /// names one original object. No recursive client walk issuing DELETEs.
    pub(super) fn remove_reviewed(
        &mut self,
        path: &str,
        target: &Target,
        remote: &BTreeMap<String, RemoteNode>,
        local: &BTreeMap<String, Entry>,
        filtered: &BTreeSet<String>,
        rules: &Rules,
    ) -> Result<bool> {
        if local.contains_key(path)
            || !self.is_synced_path(rules, path)
            || !target.current(remote.get(path), self.baseline.get(path))
            || target.review.as_ref().is_none_or(|r| !r.blocked.is_empty())
            || &self.review_missing(
                path,
                remote,
                filtered,
                self.track_original_recovery || remote_original_receipt::has_receipts(&self.db)?,
            )? != target
            || pending_planner_bookkeeping(
                &self.db,
                path,
                self.baseline.get(path),
                remote.get(path),
                remote,
                true,
            )?
        {
            // Stale consent. Replan and show the new state, do not redirect.
            return Ok(false);
        }
        let base = self.baseline[path].clone();
        let group = target.group;
        let mut children: BTreeMap<i64, BTreeMap<i64, &RemoteNode>> = BTreeMap::new();
        let mut ids = BTreeSet::from([target.id]);
        for (p, n) in remote {
            if p != path && !is_descendant(p, path) {
                continue;
            }
            if !n.is_root && n.kind == "dir" {
                children.entry(n.id).or_default();
            }
            if p != path {
                ensure!(ids.insert(n.id), "ambiguous WPS reviewed identity");
                children.entry(n.parent_id).or_default().insert(n.id, n);
            }
        }
        ensure!(
            remote.iter().all(|(p, n)| n.group_id != group
                || !ids.contains(&n.id)
                || p == path
                || is_descendant(p, path)),
            "WPS reviewed object has another selected location"
        );
        let same = |f: &WpsFile, n: &RemoteNode| {
            !f.deleted
                && f.groupid == group
                && f.id == n.id
                && f.parentid == n.parent_id
                && f.fname == n.remote_name
                && f.fver == n.fver
                && f.mtime == n.mtime
                && f.is_folder() == (n.kind == "dir")
                && (f.is_folder()
                    || (f.ftype == "file"
                        && f.fsize >= 0
                        && f.fsize as u64 == n.size
                        && f.fsha == n.fsha))
        };
        for (parent, expected) in children {
            let listing = self.client.observe_reviewed_children(group, parent)?;
            if listing.len() != expected.len()
                || !listing
                    .iter()
                    .all(|f| expected.get(&f.id).is_some_and(|n| same(f, n)))
            {
                return Ok(false);
            }
        }
        let original =
            self.client
                .observe_delete_target(group, target.parent, target.id, &target.name)?;
        if !original.is_some_and(|f| same(&f, &remote[path])) {
            return Ok(false);
        }
        self.client.check_bound_sync_session()?;
        self.w.verify()?;
        self.ensure_local_unchanged(path, None)?;
        if super::super::startup::desktop_stop_requested()?
            || self.w.state.join("pause.request").exists()
            || self.w.state.join("stop.request").exists()
            || self.w.state.join("detach.request").exists()
        {
            return Ok(false);
        }
        let intent = remote_delete::Intent::arm_reviewed(self, path, &base)?;
        let sent = (|| -> Result<()> {
            self.ensure_local_unchanged(path, None)?;
            self.client
                .delete_node_once_acknowledged(group, target.id)?;
            self.confirm_remote_deleted(&base, path)?;
            intent.settle(self)
        })();
        if let Err(error) = sent {
            return Err(error
                .context(super::super::startup::Fault {
                    stage: super::super::startup::Stage::Synchronization,
                    code: super::super::startup::Code::ReconciliationRequired,
                    metadata_type: None,
                })
                .context(
                    "Unconfirmed WPS deletion requires reconciliation; request not repeated",
                ));
        }
        Self::activity(
            path,
            "removed",
            if target.file {
                cloudsync_base::sync_protocol::ItemKind::File
            } else {
                cloudsync_base::sync_protocol::ItemKind::Dir
            },
            base.size,
        );
        Ok(true)
    }
}

/// Only the live watcher can have seen the physical object before removal.
/// Never persist this evidence or infer it from an absent path on startup.
#[derive(Default)]
pub(super) struct Live<'a> {
    observer: Option<&'a cloudsync_base::observer::Observer>,
    present: BTreeMap<String, String>,
}

impl<'a> Live<'a> {
    pub(super) fn new(observer: Option<&'a cloudsync_base::observer::Observer>) -> Self {
        Self { observer, present: BTreeMap::new() }
    }

    pub(super) fn reset(&mut self) {
        self.present.clear();
        if let Some(obs) = self.observer {
            let _ = obs.take_removals();
        }
    }

    pub(super) fn begin(&mut self, desktop: bool) -> BTreeSet<String> {
        if !desktop { return BTreeSet::new(); }
        self.observer.map(|o| o.take_removals()).unwrap_or_default()
    }

    pub(super) fn published(&mut self, path: &str, target: &Path, base: Option<&Baseline>) {
        let (Some(observer), Some(base)) = (self.observer, base) else { return };
        if base.local_file_key.is_empty() { return; }
        let Ok(meta) = fs::symlink_metadata(target) else { return };
        if !meta.file_type().is_symlink() && meta.is_dir() == (base.kind == "dir")
            && model::file_key(target, &meta) == base.local_file_key {
            observer.confirm_present(path);
            self.present.insert(path.to_owned(), base.local_file_key.clone());
        }
    }

    pub(super) fn snapshot(
        &mut self,
        removed: &mut BTreeSet<String>,
        local: &BTreeMap<String, Entry>,
        baseline: &BTreeMap<String, Baseline>,
    ) {
        if self.observer.is_none() { return; }
        if !removed.is_empty() {
            let other_keys: BTreeSet<_> = local.values().map(|e| e.file_key.as_str()).collect();
            removed.retain(|path| {
                let Some(key) = self.present.get(path) else { return false };
                !key.is_empty() && !other_keys.contains(key.as_str())
                    && !local.contains_key(path)
                    && baseline.get(path).is_some_and(|b| b.local_file_key == *key)
            });
        }
        self.present = local.iter().filter(|(_, e)| !e.file_key.is_empty())
            .map(|(path, e)| (path.clone(), e.file_key.clone())).collect();
    }
}

impl WpsSync {
    /// Use the same unfiltered re-list, journal and final verification as
    /// for a reviewed choice. A child's event never authorizes a missing parent.
    pub(super) fn propagate_observed_removals(
        &mut self,
        removed: BTreeSet<String>,
        remote: &mut BTreeMap<String, RemoteNode>,
        local: &BTreeMap<String, Entry>,
        filtered: &BTreeSet<String>,
        rules: &Rules,
    ) -> Result<()> {
        for path in removed {
            if !cloudsync_base::sync_protocol::is_event_pipe_connected() || super::super::startup::desktop_stop_requested()? {
                break;
            }
            let Some(node) = remote.get(&path) else { continue };
            if node.is_root || !path.contains('/') || local.contains_key(&path)
                || !self.is_synced_path(rules, &path) || !self.baseline.contains_key(&path)
                || path.match_indices('/').any(|(i, _)| {
                    let parent = &path[..i];
                    !remote.get(parent).is_some_and(|p| p.is_root || (p.kind == "dir"
                        && local.get(parent).is_some_and(|e| e.kind == "dir")))
                }) {
                continue;
            }
            let target = self.review_missing(&path, remote, filtered, false)?;
            if target.review.as_ref().is_none_or(|r| !r.blocked.is_empty()) {
                continue;
            }
            if self.remove_reviewed(&path, &target, remote, local, filtered, rules)? {
                remote.remove(&path);
                if !target.file {
                    remote.retain(|p, _| !is_descendant(p, &path));
                }
            }
        }
        Ok(())
    }
}

/// Journal the intention *before* creating missing local items. If the agent exits
/// after creating the parent, an absent child still means "restore", never
/// "delete the matching cloud file". No baseline or receipt is discarded.
#[doc(hidden)] pub fn prepare(
    db: &Connection,
    requested: &Targets,
    baseline: &BTreeMap<String, Baseline>,
    remote: &BTreeMap<String, RemoteNode>,
    local: &BTreeMap<String, Entry>,
) -> Result<BTreeSet<String>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT value FROM wps_meta WHERE key=?1",
            [RESTORE_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let mut active: Targets = match &raw {
        Some(raw) => serde_json::from_str(raw).context("WPS folder recovery record invalid")?,
        None if requested.is_empty() => return Ok(BTreeSet::new()),
        None => Targets::new(),
    };
    // A disappeared or excluded folder must never redirect an old request.
    // Keep incomplete work only for the same observed directory.
    active.retain(|path, target| {
        target.current(remote.get(path), baseline.get(path))
            && (!target.file || !local.contains_key(path))
    });
    for (path, folder) in requested {
        if !folder.current(remote.get(path), baseline.get(path))
            || pending_planner_bookkeeping(
                db,
                path,
                baseline.get(path),
                remote.get(path),
                remote,
                true,
            )?
        {
            continue;
        }
        if local.contains_key(path) {
            continue;
        }
        active.insert(path.clone(), folder.clone());
    }
    if active.is_empty() {
        if raw.is_some() {
            finish(db)?;
        }
    } else {
        let encoded = serde_json::to_string(&active)?;
        if raw.as_deref() != Some(&encoded) {
            db.execute(
                "INSERT INTO wps_meta(key,value) VALUES(?1,?2)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![RESTORE_KEY, encoded],
            )?;
        }
    }
    Ok(active.into_keys().collect())
}

impl WpsSync {
    pub(super) fn missing_folder_actions(
        &self,
        recovering: &BTreeSet<String>,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
    ) -> Result<Vec<Action>> {
        let mut actions = Vec::new();
        // A sorted snapshot puts a directory before any of its children.
        for (path, node) in remote {
            if node.is_root || !planner_path_skipped(recovering, path) {
                continue;
            }
            if let Some(entry) = local.get(path) {
                ensure!(
                    entry.kind == node.kind,
                    "WPS folder recovery path occupied by another item"
                );
                continue;
            }
            if node.kind == "dir" {
                actions.push(Action::CreateLocalDir { path: path.clone() });
            } else {
                ensure!(
                    node.kind == "file",
                    "WPS folder recovery encountered an unknown item"
                );
                actions.push(self.new_file_action(path, node));
            }
        }
        Ok(actions)
    }
}

#[doc(hidden)] pub fn finish(db: &Connection) -> Result<()> {
    db.execute("DELETE FROM wps_meta WHERE key=?1", [RESTORE_KEY])?;
    Ok(())
}
