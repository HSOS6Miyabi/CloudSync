//! A committed intent means the request may already have been sent. Never
//! replay it, including after a crash between the SQLite commit and the POST.
use super::*;

const KEY: &str = "remote_delete_intent_v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    path: String,
    baseline: Baseline,
    binding: String,
    transform: String,
}

fn meta(db: &Connection, key: &str) -> Result<String> {
    Ok(
        db.query_row("SELECT value FROM wps_meta WHERE key=?1", [key], |r| {
            r.get(0)
        })?,
    )
}

impl Intent {
    fn check(&self, db: &Connection) -> Result<()> {
        let b = &self.baseline;
        ensure!(
            model::valid_path(&self.path)
                && self.path.contains('/')
                && b.kind == "file"
                && b.remote_id > 0
                && b.group_id > 0
                && b.fver > 0
                && b.parent_id >= 0
                && !b.remote_name.is_empty(),
            "invalid WPS delete intent"
        );
        ensure!(
            meta(db, "binding")? == self.binding
                && meta(db, "transform_fingerprint")? == self.transform,
            "WPS delete intent binding changed"
        );
        let raw: String = db.query_row(
            "SELECT data FROM wps_base WHERE path=?1",
            [&self.path],
            |r| r.get(0),
        )?;
        ensure!(
            serde_json::from_str::<Baseline>(&raw)? == *b,
            "WPS delete intent baseline changed"
        );
        Ok(())
    }

    pub(super) fn load(db: &Connection) -> Result<Option<Self>> {
        let raw: Option<String> = db
            .query_row("SELECT value FROM wps_meta WHERE key=?1", [KEY], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(raw) = raw else { return Ok(None) };
        let intent: Self =
            serde_json::from_str(&raw).context("decode pending WPS file deletion")?;
        intent.check(db)?;
        Ok(Some(intent))
    }

    pub(super) fn arm(
        db: &mut Connection,
        path: &str,
        b: &Baseline,
        #[cfg(feature = "owned-wps-loopback-fixture")] fail_before_commit: bool,
    ) -> Result<Self> {
        let tx = db.transaction()?;
        let intent = Self {
            path: path.to_owned(),
            baseline: b.clone(),
            binding: meta(&tx, "binding")?,
            transform: meta(&tx, "transform_fingerprint")?,
        };
        intent.check(&tx)?;
        // A single in-flight deletion. Never overwrite an unresolved intent.
        ensure!(
            tx.execute(
                "INSERT INTO wps_meta(key,value) VALUES(?1,?2)",
                params![KEY, serde_json::to_string(&intent)?]
            )? == 1,
            "cannot arm WPS file deletion"
        );
        // Exercise SQLite transaction rollback without installing a prohibited trigger.
        #[cfg(feature = "owned-wps-loopback-fixture")]
        ensure!(!fail_before_commit, "intent write failed");
        tx.commit()?;
        Ok(intent)
    }

    pub(super) fn settle(&self, sync: &mut WpsSync) -> Result<()> {
        sync.w.verify()?;
        sync.ensure_local_unchanged(&self.path, None)?;
        ensure!(
            sync.baseline.get(&self.path) == Some(&self.baseline),
            "WPS delete intent no longer matches index"
        );
        #[cfg(feature = "owned-wps-loopback-fixture")]
        let fail_before_commit =
            sync.take_namespace_fixture_fault(NamespaceFixtureFault::RemoteDeleteSettle);
        let tx = sync.db.transaction()?;
        self.check(&tx)?;
        ensure!(
            tx.execute(
                "DELETE FROM wps_meta WHERE key=?1 AND value=?2",
                params![KEY, serde_json::to_string(self)?]
            )? == 1,
            "pending WPS deletion changed"
        );
        ensure!(
            tx.execute("DELETE FROM wps_base WHERE path=?1", [&self.path])? == 1,
            "missing WPS deletion baseline"
        );
        #[cfg(feature = "owned-wps-loopback-fixture")]
        ensure!(!fail_before_commit, "fixture settlement interrupted");
        tx.commit()?;
        sync.baseline.remove(&self.path);
        Ok(())
    }

    pub(super) fn reconcile(
        &self,
        sync: &mut WpsSync,
        rules: &Rules,
        remote: &BTreeMap<String, RemoteNode>,
        shield: &mut LocalRecycleShield,
    ) -> Result<bool> {
        let b = &self.baseline;
        ensure!(
            sync.baseline.get(&self.path) == Some(b),
            "pending WPS deletion baseline mismatch"
        );
        let visible = remote
            .values()
            .any(|node| node.group_id == b.group_id && node.id == b.remote_id);
        if !visible
            && !remote.contains_key(&self.path)
            && !sync.w.inspect(&self.path, None, true)?.exists()
            && sync.is_synced_path(rules, &self.path)
            && !shield.retain_baseline(&self.path)
            && sync
                .client
                .observe_delete_target(b.group_id, b.parent_id, b.remote_id, &b.remote_name)?
                .is_none()
        {
            self.settle(sync)?;
            return Ok(false);
        }
        // Keep this path, aliases, and parent topology out of rename,
        // exclusion pruning and ordinary planning. Stable siblings may sync.
        shield.add_path(&self.path)?;
        shield.ids.insert((b.group_id, b.remote_id));
        shield
            .names
            .insert((b.group_id, b.parent_id, b.remote_name.clone()));
        if b.parent_id > 0 {
            shield.parents.insert((b.group_id, b.parent_id));
        }
        if !b.local_file_key.is_empty() {
            shield.local_keys.insert(b.local_file_key.clone());
        }
        shield.project_baseline(&sync.baseline)?;
        Ok(true)
    }
}
