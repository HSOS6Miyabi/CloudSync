//! A committed intent means the request may already have been sent. Never
//! replay it, including after a crash between the SQLite commit and the POST.
use super::*;

const KEY: &str = "remote_delete_intent_v1";

/// The journal refers to the persistent main index only. Ignore no ambiguous
/// schema: temporary shadows or triggers can invalidate a successful write.
fn qualified_schema(db: &Connection) -> Result<()> {
    let interference: bool = db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM temp.sqlite_master WHERE
                (type IN ('table','view','trigger') AND
                 lower(tbl_name) IN ('wps_meta','wps_base'))
            UNION ALL SELECT 1 FROM main.sqlite_master WHERE
                (type='trigger' AND lower(tbl_name) IN ('wps_meta','wps_base'))
                OR (type='view' AND lower(name) IN ('wps_meta','wps_base')))",
        [], |r| r.get(0),
    )?;
    ensure!(!interference, "WPS remote deletion journal schema interference");
    Ok(())
}

/// A committed arm must survive a process restart before external mutation.
/// The ordinary WPS index uses file-backed WAL with synchronous FULL.
fn qualified_mutation(db: &Connection) -> Result<()> {
    qualified_schema(db)?;
    let synchronous: i64 = db.query_row("PRAGMA main.synchronous", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    ensure!(
        db.path().is_some_and(|p| !p.is_empty())
            && matches!(synchronous, 2 | 3)
            && matches!(journal.as_str(), "delete" | "truncate" | "persist" | "wal"),
        "WPS remote deletion requires a file-backed durable journal"
    );
    Ok(())
}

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
        db.query_row("SELECT value FROM main.wps_meta WHERE key=?1", [key], |r| {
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
            "SELECT data FROM main.wps_base WHERE path=?1",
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
        qualified_schema(db)?;
        let raw: Option<String> = db
            .query_row("SELECT value FROM main.wps_meta WHERE key=?1", [KEY], |r| {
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
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        qualified_mutation(&tx)?;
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
                "INSERT INTO main.wps_meta(key,value) VALUES(?1,?2)",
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
        let tx = sync.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        qualified_mutation(&tx)?;
        self.check(&tx)?;
        ensure!(
            tx.execute(
                "DELETE FROM main.wps_meta WHERE key=?1 AND value=?2",
                params![KEY, serde_json::to_string(self)?]
            )? == 1,
            "pending WPS deletion changed"
        );
        ensure!(
            tx.execute("DELETE FROM main.wps_base WHERE path=?1", [&self.path])? == 1,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
             CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;",
        ).unwrap();
        db
    }

    #[test]
    fn remote_delete_reader_rejects_ambiguous_schema_and_preserves_main_intent() {
        for ddl in [
            "CREATE TEMP TABLE WPS_META(key TEXT PRIMARY KEY,value TEXT)",
            "CREATE TEMP VIEW wps_base AS SELECT 'x' AS path,'y' AS data",
            "CREATE TRIGGER main.test_delete_before BEFORE INSERT ON wps_meta BEGIN SELECT 1; END",
            "CREATE TEMP TRIGGER test_delete_before BEFORE DELETE ON main.wps_base BEGIN SELECT 1; END",
        ] {
            let db = memory_fixture();
            db.execute("INSERT INTO main.wps_meta VALUES(?1,'pending')", [KEY]).unwrap();
            db.execute_batch(ddl).unwrap();
            assert!(Intent::load(&db).err().expect("read must refuse").to_string().contains("schema interference"));
            assert_eq!(db.query_row("SELECT value FROM main.wps_meta WHERE key=?1", [KEY],
                |r| r.get::<_,String>(0)).unwrap(), "pending");
        }
    }

    #[test]
    fn remote_delete_memory_cannot_arm_and_ordinary_absent_reader_stays_compatible() {
        let mut db = memory_fixture();
        assert!(Intent::load(&db).unwrap().is_none());
        // Call the actual arm entry point. It must fail before inspecting
        // even the fixture baseline or writing an intent.
        let baseline = Baseline::dir(1, 2, 0, "fixture", 1, 1);
        #[cfg(feature = "owned-wps-loopback-fixture")]
        let result = Intent::arm(&mut db, "root/fixture", &baseline, false);
        #[cfg(not(feature = "owned-wps-loopback-fixture"))]
        let result = Intent::arm(&mut db, "root/fixture", &baseline);
        assert!(result.err().expect("arm must refuse").to_string().contains("file-backed durable journal"));
        assert!(Intent::load(&db).unwrap().is_none());
        db.execute("INSERT INTO main.wps_meta VALUES(?1,'pending')", [KEY]).unwrap();
        assert!(Intent::load(&db).err().expect("read must refuse").to_string().contains("decode pending WPS file deletion"));
        assert_eq!(db.query_row("SELECT COUNT(*) FROM main.wps_meta WHERE key=?1", [KEY],
            |r| r.get::<_,i64>(0)).unwrap(), 1);
    }
}
