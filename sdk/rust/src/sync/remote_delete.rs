//! Persist before submission. A leftover intent is never sent again.
use super::*;
const KEY: &str = "remote_delete_v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    binding: String,
    root: String,
    transform: Option<String>,
    path: String,
    baseline: Baseline,
}

fn binding(db: &Connection) -> Result<String> {
    Ok(
        db.query_row("SELECT value FROM sync_meta WHERE key='binding'", [], |r| {
            r.get(0)
        })?,
    )
}
fn overlaps(a: &str, b: &str) -> bool {
    fn below(a: &str, b: &str) -> bool {
        a.strip_prefix(b).is_some_and(|s| s.starts_with('/'))
    }
    a == b || below(a, b) || below(b, a)
}
pub(super) fn overlaps_case(a: &str, b: &str) -> bool {
    overlaps(&a.to_lowercase(), &b.to_lowercase())
}
impl Intent {
    fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap()
    }
    fn check(&self, db: &Connection) -> Result<()> {
        let b = &self.baseline;
        ensure!(
            binding(db)? == self.binding
                && valid_path(&self.path)
                && self.path == b.remote_name
                && b.remote_id > 0
                && b.group_id > 0
                && b.parent_id >= 0
                && ((b.kind == "file" && b.fver > 0) || (b.kind == "dir" && b.fver >= 0)),
            "invalid WPS SDK delete intent"
        );
        let raw: String = db.query_row(
            "SELECT data FROM sync_base WHERE path=?1",
            [&self.path],
            |r| r.get(0),
        )?;
        ensure!(
            serde_json::from_str::<Baseline>(&raw)? == *b,
            "WPS SDK delete baseline changed"
        );
        Ok(())
    }
    fn observe(&self, sync: &Syncer) -> Result<Option<WpsFile>> {
        let b = &self.baseline;
        sync.client
            .observe_delete_target(b.group_id, b.parent_id, b.remote_id, self.name())
    }

    fn check_binding(&self, sync: &Syncer) -> Result<()> {
        sync.root_lease.verify(&sync.root)?;
        ensure!(
            self.root == digest(sync.root.as_os_str().as_encoded_bytes())
                && self.transform == sync.client.transform_fingerprint()
                && self.baseline.group_id == sync.scope.group_id
                && sync.baseline.get(&self.path) == Some(&self.baseline),
            "WPS SDK delete binding changed"
        );
        Ok(())
    }
    fn check_local(&self, sync: &Syncer) -> Result<()> {
        self.check_binding(sync)?;
        let mut path = sync.root.clone();
        let mut missing = false;
        for part in self.path.split('/') {
            path.push(part);
            let rel = path
                .strip_prefix(&sync.root)?
                .to_string_lossy()
                .replace('\\', "/");
            ensure!(
                !crate::model::is_reserved_dot_segment(part) && !sync.globs.is_match(&rel),
                "pending WPS SDK deletion excluded"
            );
            if missing {
                continue;
            }
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing = true,
                Err(e) => return Err(e.into()),
                Ok(m) => ensure!(
                    m.is_dir() && !m.file_type().is_symlink() && path.canonicalize()? == path,
                    "WPS SDK deletion path restored or replaced"
                ),
            }
        }
        ensure!(missing, "WPS SDK deletion path restored");
        Ok(())
    }
    fn settle(&self, sync: &mut Syncer, raw: &str) -> Result<()> {
        self.check_local(sync)?;
        let tx = sync.db.transaction()?;
        self.check(&tx)?;
        ensure!(
            tx.execute(
                "DELETE FROM sync_meta WHERE key=?1 AND value=?2",
                params![KEY, raw]
            )? == 1,
            "pending WPS SDK deletion changed"
        );
        ensure!(
            tx.execute("DELETE FROM sync_base WHERE path=?1", [&self.path])? == 1,
            "missing WPS SDK deletion baseline"
        );
        tx.commit()?;
        sync.baseline.remove(&self.path);
        Ok(())
    }
}

impl Syncer {
    pub(super) fn delete_remote_once(&mut self, path: &str, node: &RemoteNode) -> Result<()> {
        let b = self
            .baseline
            .get(path)
            .context("missing WPS SDK delete baseline")?
            .clone();
        ensure!(
            self.options.delete_remote
                && b.kind == node.kind
                && b.remote_id == node.id
                && b.group_id == node.group_id
                && b.parent_id == node.parent_id
                && b.fver == node.fver
                && (b.kind == "dir" || b.remote_matches(node))
                && !self.pending_restore.iter().any(|p| overlaps_case(p, path)),
            "WPS SDK delete target changed"
        );
        let intent = Intent {
            binding: binding(&self.db)?,
            root: digest(self.root.as_os_str().as_encoded_bytes()),
            transform: self.client.transform_fingerprint(),
            path: path.to_owned(),
            baseline: b,
        };
        intent.check(&self.db)?;
        intent.check_local(self)?;
        let current = intent
            .observe(self)?
            .context("WPS SDK delete target no longer visible")?;
        ensure!(
            current.id == node.id
                && current.fname == intent.name()
                && current.groupid == node.group_id
                && current.parentid == node.parent_id
                && current.is_folder() == (node.kind == "dir")
                && current.fver == node.fver
                && (current.is_folder()
                    || (current.fsize == node.size as i64
                        && current.fsha == node.fsha
                        && current.mtime == node.mtime)),
            "WPS SDK delete target changed before submission"
        );
        if current.is_folder() {
            // The planner cannot see excluded or hidden children.
            ensure!(
                self.client
                    .observe_directory_readonly(node.group_id, node.id)?
                    .files
                    .is_empty(),
                "WPS SDK refuses recursive deletion of a nonempty directory"
            );
        }
        intent.check_local(self)?;
        let raw = serde_json::to_string(&intent)?;
        let tx = self.db.transaction()?;
        intent.check(&tx)?;
        tx.execute(
            "INSERT INTO sync_meta(key,value) VALUES(?1,?2)",
            params![KEY, raw],
        )?;
        tx.commit()?;
        self.client
            .delete_node_once_acknowledged(node.group_id, node.id)?;
        ensure!(
            intent.observe(self)?.is_none(),
            "WPS SDK deletion not confirmed"
        );
        intent.settle(self, &raw)
    }

    pub(super) fn reconcile_delete(
        &mut self,
        local: &BTreeMap<String, LocalNode>,
        remote: &BTreeMap<String, RemoteNode>,
        case_aliases: &mut BTreeSet<String>,
    ) -> Result<Option<String>> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT value FROM sync_meta WHERE key=?1", [KEY], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(raw) = raw else { return Ok(None) };
        let intent: Intent = serde_json::from_str(&raw)?;
        intent.check(&self.db)?;
        // Protect even baseline-only aliases before check_local can stat a
        // stale spelling, and before the planner can release the group.
        let pending = intent.path.to_lowercase();
        let components: Vec<_> = prefixes(&intent.path).map(str::to_owned).collect();
        let keys = local
            .keys()
            .chain(remote.keys())
            .chain(self.baseline.keys())
            .filter(|p| overlaps(&p.to_lowercase(), &pending))
            .chain(&components)
            .collect();
        for group in case_groups(&keys).into_values() {
            case_aliases.extend(group.into_iter().cloned());
        }
        if case_aliases.iter().any(|path| overlaps(&path.to_lowercase(), &pending)) {
            intent.check_binding(self)?;
            return Ok(Some(intent.path));
        }
        intent.check_local(self)?;
        let b = &intent.baseline;
        for (path, node) in remote {
            if node.group_id == b.group_id && node.id == b.remote_id {
                ensure!(path == &intent.path, "pending WPS SDK delete target moved");
                return Ok(Some(intent.path));
            }
        }
        if remote.contains_key(&intent.path) || intent.observe(self)?.is_some() {
            return Ok(Some(intent.path));
        }
        intent.settle(self, &raw)?;
        Ok(None)
    }
}

pub(super) fn hold(plan: &mut Plan, pending: &str) {
    plan.renames
        .retain(|(from, to)| !overlaps_case(from, pending) && !overlaps_case(to, pending));
    plan.actions.retain(|a| {
        !overlaps_case(a.path(), pending)
            && !matches!(
                a,
                Action::DeleteRemoteFile { .. } | Action::DeleteRemoteDir { .. }
            )
    });
}
