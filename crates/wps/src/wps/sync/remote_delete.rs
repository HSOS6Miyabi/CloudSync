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

/// Accept the existing two TEXT columns and one key primary index. Old
/// nullable value columns and rowid/non-rowid layouts remain compatible.
/// Additional unique constraints could replace a different metadata row.
fn qualified_table(db: &Connection, table: &str, key: &str, value: &str) -> Result<()> {
    let kind: String = db.query_row(
        "SELECT type FROM main.sqlite_master WHERE name=?1 COLLATE NOCASE", [table],
        |r| r.get(0),
    )?;
    ensure!(kind == "table", "WPS remote deletion journal table differs");
    let mut q = db.prepare("SELECT name,type,pk,hidden FROM pragma_table_xinfo(?1,'main') ORDER BY cid")?;
    let columns = q.query_map([table], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,
        r.get::<_,i64>(2)?,r.get::<_,i64>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(columns.len()==2
        && columns[0].0 == key && columns[0].1.eq_ignore_ascii_case("TEXT")
        && columns[0].2 == 1 && columns[0].3 == 0
        && columns[1].0 == value && columns[1].1.eq_ignore_ascii_case("TEXT")
        && columns[1].2 == 0 && columns[1].3 == 0,
        "WPS remote deletion journal column or primary key differs");
    let mut q = db.prepare("SELECT origin,partial FROM pragma_index_list(?1,'main') WHERE [unique]=1")?;
    let indexes = q.query_map([table], |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(indexes.len()==1 && indexes[0].0=="pk" && indexes[0].1==0,
        "WPS remote deletion journal unique constraint differs");
    Ok(())
}

fn read_unique(db: &Connection, sql: &str, key: &str) -> Result<Option<String>> {
    let mut query = db.prepare(sql)?;
    let mut rows = query.query([key])?;
    let value = rows.next()?.map(|row| row.get::<_,String>(0)).transpose()?;
    ensure!(rows.next()?.is_none(), "WPS remote deletion journal duplicate binding");
    Ok(value)
}

fn pending(db: &Connection) -> Result<Option<String>> {
    read_unique(db, "SELECT value FROM main.wps_meta WHERE key=?1 LIMIT 2", KEY)
}

fn require_no_intent(db: &Connection) -> Result<()> {
    ensure!(pending(db)?.is_none(), "WPS remote deletion already pending");
    Ok(())
}

/// A committed arm must survive a process restart before external mutation.
/// The ordinary WPS index uses file-backed WAL with synchronous FULL.
fn qualified_mutation(db: &Connection) -> Result<()> {
    qualified_schema(db)?;
    qualified_table(db, "wps_meta", "key", "value")?;
    qualified_table(db, "wps_base", "path", "data")?;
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
    // Present only for a directory explicitly confirmed by the desktop user.
    // Old single-file intents retain byte-for-byte serialization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reviewed_tree: Option<String>,
}

fn meta(db: &Connection, key: &str) -> Result<String> {
    read_unique(db, "SELECT value FROM main.wps_meta WHERE key=?1 LIMIT 2", key)?
        .context("WPS remote deletion journal binding unavailable")
}

impl Intent {
    fn check(&self, db: &Connection) -> Result<()> {
        let b = &self.baseline;
        ensure!(
            model::valid_path(&self.path)
                && self.path.contains('/')
                && match &self.reviewed_tree {
                    Some(digest) => b.kind == "dir" && b.fver >= 0 && cloudsync_base::ordinary_file::valid_digest(digest),
                    None => b.kind == "file" && b.fver > 0,
                }
                && b.remote_id > 0
                && b.group_id > 0
                && b.parent_id >= 0
                && !b.remote_name.is_empty(),
            "invalid WPS delete intent"
        );
        ensure!(
            meta(db, "binding")? == self.binding
                && meta(db, "transform_fingerprint")? == self.transform,
            "WPS delete intent binding changed"
        );
        let raw = read_unique(db, "SELECT data FROM main.wps_base WHERE path=?1 LIMIT 2", &self.path)?
            .context("WPS remote deletion baseline unavailable")?;
        ensure!(
            serde_json::from_str::<Baseline>(&raw)? == *b,
            "WPS delete intent baseline changed"
        );
        Ok(())
    }

    pub(super) fn load(db: &Connection) -> Result<Option<Self>> {
        qualified_schema(db)?;
        qualified_table(db, "wps_meta", "key", "value")?;
        let Some(raw) = pending(db)? else { super::remote_original_receipt::validate_pending(db,None)?;return Ok(None) };
        let intent: Self =
            serde_json::from_str(&raw).context("decode pending WPS file deletion")?;
        qualified_table(db, "wps_base", "path", "data")?;
        intent.check(db)?;
        super::remote_original_receipt::validate_pending(db,Some(&intent.path))?;
        Ok(Some(intent))
    }

    pub(super) fn arm(
        db:&mut Connection,path:&str,b:&Baseline,
        #[cfg(feature = "owned-wps-loopback-fixture")] fail_before_commit:bool,
    )->Result<Self>{
        #[cfg(feature = "owned-wps-loopback-fixture")]
        {Self::arm_with_tracking(db,path,b,false,fail_before_commit)}
        #[cfg(not(feature = "owned-wps-loopback-fixture"))]
        {Self::arm_with_tracking(db,path,b,false)}
    }

    pub(super) fn arm_with_tracking(
        db: &mut Connection,
        path: &str,
        b: &Baseline,
        tracking_required:bool,
        #[cfg(feature = "owned-wps-loopback-fixture")] fail_before_commit: bool,
    ) -> Result<Self> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        qualified_mutation(&tx)?;
        require_no_intent(&tx)?;
        let intent = Self {
            path: path.to_owned(),
            baseline: b.clone(),
            binding: meta(&tx, "binding")?,
            transform: meta(&tx, "transform_fingerprint")?,
            reviewed_tree: None,
        };
        intent.check(&tx)?;
        super::remote_original_receipt::arm_if_witnessed(&tx,path,b,tracking_required)?;
        // A single in-flight deletion. Explicitly ABORT even if a legacy
        // primary-key conflict policy would otherwise replace the row.
        let raw=serde_json::to_string(&intent)?;
        ensure!(
            tx.execute(
                "INSERT OR ABORT INTO main.wps_meta(key,value) VALUES(?1,?2)",
                params![KEY, raw]
            )? == 1,
            "cannot arm WPS file deletion"
        );
        ensure!(pending(&tx)?.as_deref()==Some(raw.as_str()), "WPS remote deletion intent readback differs");
        // Exercise SQLite transaction rollback without installing a prohibited trigger.
        #[cfg(feature = "owned-wps-loopback-fixture")]
        ensure!(!fail_before_commit, "intent write failed");
        tx.commit()?;
        Ok(intent)
    }

    fn tree_digest(db: &Connection, baseline: &BTreeMap<String, Baseline>, path: &str) -> Result<String> {
        let rows = observe_conflict_baseline_tree(db, baseline, path)?;
        ensure!(rows.contains_key(path), "WPS reviewed directory baseline missing");
        Ok(blake3::hash(&serde_json::to_vec(&rows)?).to_hex().to_string())
    }

    /// Exactly one reviewed top-level target. A crash after arming must
    /// reconcile by observing absence, never by repeating the provider POST.
    pub(super) fn arm_reviewed(sync: &mut WpsSync, path: &str, base: &Baseline) -> Result<Self> {
        ensure!(!sync.track_original_recovery && !super::remote_original_receipt::has_receipts(&sync.db)?,
            "WPS tracked originals require separate deletion review");
        if base.kind == "file" {
            #[cfg(feature = "owned-wps-loopback-fixture")]
            return Self::arm(&mut sync.db, path, base, false);
            #[cfg(not(feature = "owned-wps-loopback-fixture"))]
            return Self::arm(&mut sync.db, path, base);
        }
        let tx = sync.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        qualified_mutation(&tx)?;
        require_no_intent(&tx)?;
        let intent = Self {
            path: path.to_owned(),
            baseline: base.clone(),
            binding: meta(&tx, "binding")?,
            transform: meta(&tx, "transform_fingerprint")?,
            reviewed_tree: Some(Self::tree_digest(&tx, &sync.baseline, path)?),
        };
        intent.check(&tx)?;
        let raw = serde_json::to_string(&intent)?;
        ensure!(tx.execute("INSERT OR ABORT INTO main.wps_meta(key,value) VALUES(?1,?2)",
            params![KEY, raw])? == 1 && pending(&tx)?.as_deref() == Some(raw.as_str()),
            "cannot arm WPS reviewed directory deletion");
        tx.commit()?;
        Ok(intent)
    }

    pub(super) fn settle(&self, sync: &mut WpsSync) -> Result<()> {
        sync.w.verify()?;
        #[cfg(windows)]
        if sync.track_original_recovery||super::remote_original_receipt::has_receipts(&sync.db)?{
            sync.original_tracking_lease.as_ref().context("WPS original terminal receipt owner unavailable")?.verify(sync)?;
        }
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
        if let Some(reviewed) = &self.reviewed_tree {
            ensure!(Self::tree_digest(&tx, &sync.baseline, &self.path)? == *reviewed,
                "WPS reviewed directory baseline changed");
        } else {
            super::remote_original_receipt::settle_if_armed(&tx,&self.path,&self.baseline)?;
        }
        let raw=serde_json::to_string(self)?;
        ensure!(pending(&tx)?.as_deref()==Some(raw.as_str()), "pending WPS deletion changed");
        ensure!(
            tx.execute(
                "DELETE FROM main.wps_meta WHERE key=?1 AND value=?2",
                params![KEY, raw]
            )? == 1,
            "pending WPS deletion changed"
        );
        if self.reviewed_tree.is_some() {
            delete_baseline_tree_exact(&tx, &self.path)?;
        } else {
            ensure!(tx.execute("DELETE FROM main.wps_base WHERE path=?1", [&self.path])? == 1,
                "missing WPS deletion baseline");
        }
        #[cfg(feature = "owned-wps-loopback-fixture")]
        ensure!(!fail_before_commit, "fixture settlement interrupted");
        tx.commit()?;
        if self.reviewed_tree.is_some() {
            sync.baseline.retain(|p, _| p != &self.path && !is_descendant(p, &self.path));
        } else {
            sync.baseline.remove(&self.path);
        }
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
    #[test]
    fn remote_delete_reader_refuses_missing_keys_duplicate_rows_and_extra_unique_constraints() {
        for ddl in [
            "CREATE TABLE wps_meta(key TEXT,value TEXT)",
            "CREATE TABLE wps_meta(key TEXT,value TEXT UNIQUE)",
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT UNIQUE ON CONFLICT REPLACE)",
        ] {
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch(ddl).unwrap();
            db.execute("INSERT INTO main.wps_meta VALUES(?1,'pending')",[KEY]).unwrap();
            assert!(Intent::load(&db).is_err());
            assert_eq!(db.query_row("SELECT value FROM main.wps_meta WHERE key=?1",[KEY],
                |r|r.get::<_,String>(0)).unwrap(),"pending");
        }

        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT,value TEXT);
            CREATE TABLE wps_base(path TEXT,data TEXT);").unwrap();
        db.execute("INSERT INTO main.wps_meta VALUES(?1,'old'),(?1,'new')",[KEY]).unwrap();
        db.execute_batch("INSERT INTO main.wps_base VALUES('root/file','old'),('root/file','new')").unwrap();
        assert!(pending(&db).is_err());
        assert!(read_unique(&db,"SELECT data FROM main.wps_base WHERE path=?1 LIMIT 2","root/file").is_err());
        assert!(Intent::load(&db).is_err());
        assert!(qualified_table(&db,"wps_base","path","data").is_err());
        assert_eq!(db.query_row("SELECT COUNT(*) FROM main.wps_meta WHERE key=?1",[KEY],
            |r|r.get::<_,i64>(0)).unwrap(),2);
    }

    #[test]
    fn remote_delete_preinsert_guard_refuses_pending_even_with_replace_policy() {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY ON CONFLICT REPLACE,value TEXT);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT);").unwrap();
        qualified_table(&db,"wps_meta","key","value").unwrap();
        qualified_table(&db,"wps_base","path","data").unwrap();
        require_no_intent(&db).unwrap();
        db.execute("INSERT INTO main.wps_meta VALUES(?1,'original')",[KEY]).unwrap();
        assert!(require_no_intent(&db).unwrap_err().to_string().contains("already pending"));
        assert_eq!(pending(&db).unwrap().as_deref(),Some("original"));
    }
    #[test]
    fn remote_delete_durable_wal_arm_reopen_preserves_exact_intent_and_baseline() {
        // The only physical artifact is a fresh, own temporary SQLite DB.
        // No provider, workspace file, or actual deletion request is opened.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("owned-delete-intent.sqlite");
        let logical = "root/fixture.bin";
        let binding = "a".repeat(64);
        let payload = b"synthetic prior file bytes";
        let local = Entry {
            kind: "file".into(), size: payload.len() as u64,
            hash: blake3::hash(payload).to_hex().to_string(), modified: 1,
            file_key: "1:3".into(), ..Entry::default()
        };
        let remote = WpsFile {
            id: 3, groupid: 1, parentid: 2, fname: "fixture.bin".into(),
            ftype: "file".into(), fsize: payload.len() as i64,
            fver: 4, mtime: 2, fsha: "c".repeat(40), ..WpsFile::default()
        };
        let baseline = Baseline::from_parts(&local, &remote, 2);
        let baseline_raw = serde_json::to_string(&baseline).unwrap();
        let open = || {
            let db=Connection::open(&db_path).unwrap();
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;").unwrap();
            assert_eq!(db.query_row("PRAGMA main.journal_mode", [], |r| r.get::<_,String>(0)).unwrap(), "wal");
            assert_eq!(db.query_row("PRAGMA main.synchronous", [], |r| r.get::<_,i64>(0)).unwrap(), 2);
            db
        };
        let committed_raw = {
            let mut db=open();
            db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
            db.execute("INSERT INTO main.wps_meta VALUES('binding',?1),('transform_fingerprint','off')",[&binding]).unwrap();
            db.execute("INSERT INTO main.wps_base VALUES(?1,?2)",params![logical,baseline_raw]).unwrap();
            #[cfg(feature="owned-wps-loopback-fixture")]
            let arm=Intent::arm(&mut db,logical,&baseline,false);
            #[cfg(not(feature="owned-wps-loopback-fixture"))]
            let arm=Intent::arm(&mut db,logical,&baseline);
            let arm=arm.unwrap();
            let raw=serde_json::to_string(&arm).unwrap();
            assert_eq!(pending(&db).unwrap().as_deref(),Some(raw.as_str()));
            raw
        };
        for _ in 0..2 {
            let mut db=open();
            let loaded=Intent::load(&db).unwrap().unwrap();
            assert_eq!(serde_json::to_string(&loaded).unwrap(),committed_raw);
            assert_eq!(loaded.path,logical);
            assert_eq!(loaded.binding,binding);
            assert_eq!(loaded.transform,"off");
            assert!(loaded.baseline == baseline);
            #[cfg(feature="owned-wps-loopback-fixture")]
            let rearm=Intent::arm(&mut db,logical,&baseline,false);
            #[cfg(not(feature="owned-wps-loopback-fixture"))]
            let rearm=Intent::arm(&mut db,logical,&baseline);
            assert!(rearm.err().expect("pending must not be replaced").to_string().contains("already pending"));
            assert_eq!(pending(&db).unwrap().as_deref(),Some(committed_raw.as_str()));
            assert_eq!(read_unique(&db,"SELECT data FROM main.wps_base WHERE path=?1 LIMIT 2",logical).unwrap().as_deref(),
                Some(baseline_raw.as_str()));
            assert_eq!(db.query_row("SELECT COUNT(*) FROM main.wps_meta WHERE key=?1",[KEY],
                |r|r.get::<_,i64>(0)).unwrap(),1);
        }
    }
    // An orderly reopen with a pending intent but changed context must not
    // replace the intent, retire the baseline, or synthesize a new binding.
    #[test]
    fn remote_delete_reopen_refuses_drift_and_retains_original_intent() {
        let payload=b"synthetic pending leaf";
        let logical="root/fixture.bin";
        let binding="a".repeat(64);
        let local=Entry{kind:"file".into(),size:payload.len() as u64,
            hash:blake3::hash(payload).to_hex().to_string(),modified:1,
            file_key:"1:3".into(),..Entry::default()};
        let remote=WpsFile{id:3,groupid:1,parentid:2,fname:"fixture.bin".into(),
            ftype:"file".into(),fsize:payload.len() as i64,fver:4,mtime:2,
            fsha:"c".repeat(40),..WpsFile::default()};
        let baseline=Baseline::from_parts(&local,&remote,2);
        let original_baseline=serde_json::to_string(&baseline).unwrap();
        let mut other=baseline.clone();
        other.fver+=1;
        let altered_baseline=serde_json::to_string(&other).unwrap();
        for drift in ["binding","transform","baseline"] {
            let dir=tempfile::tempdir().unwrap();
            let path=dir.path().join("owned-drift.sqlite");
            let open=|| {
                let db=Connection::open(&path).unwrap();
                db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;").unwrap();
                assert_eq!(db.query_row("PRAGMA main.journal_mode",[],|r|r.get::<_,String>(0)).unwrap(),"wal");
                assert_eq!(db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0)).unwrap(),2);
                db
            };
            let committed={
                let mut db=open();
                db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                    CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
                db.execute("INSERT INTO main.wps_meta VALUES('binding',?1),('transform_fingerprint','off')",[&binding]).unwrap();
                db.execute("INSERT INTO main.wps_base VALUES(?1,?2)",params![logical,original_baseline]).unwrap();
                #[cfg(feature="owned-wps-loopback-fixture")]
                let result=Intent::arm(&mut db,logical,&baseline,false);
                #[cfg(not(feature="owned-wps-loopback-fixture"))]
                let result=Intent::arm(&mut db,logical,&baseline);
                let raw=serde_json::to_string(&result.unwrap()).unwrap();
                assert_eq!(pending(&db).unwrap().as_deref(),Some(raw.as_str()));
                raw
            };
            // Change ONLY the isolated synthetic DB, then close it again.
            {
                let db=open();
                match drift {
                    "binding"=>assert_eq!(db.execute("UPDATE main.wps_meta SET value=?1 WHERE key='binding'",["b".repeat(64)]).unwrap(),1),
                    "transform"=>assert_eq!(db.execute("UPDATE main.wps_meta SET value='fixture-changed' WHERE key='transform_fingerprint'",[]).unwrap(),1),
                    "baseline"=>assert_eq!(db.execute("UPDATE main.wps_base SET data=?1 WHERE path=?2",params![altered_baseline,logical]).unwrap(),1),
                    _=>unreachable!(),
                }
            }
            {
                let mut db=open();
                let error=Intent::load(&db).err().expect("context drift must reject load");
                assert!(error.to_string().contains(if drift=="baseline"{"baseline changed"}else{"binding changed"}));
                #[cfg(feature="owned-wps-loopback-fixture")]
                let rearm=Intent::arm(&mut db,logical,&baseline,false);
                #[cfg(not(feature="owned-wps-loopback-fixture"))]
                let rearm=Intent::arm(&mut db,logical,&baseline);
                assert!(rearm.err().expect("drift cannot replace pending intent").to_string().contains("already pending"));
                assert_eq!(pending(&db).unwrap().as_deref(),Some(committed.as_str()));
                assert_eq!(meta(&db,"binding").unwrap(),if drift=="binding"{"b".repeat(64)}else{binding.clone()});
                assert_eq!(meta(&db,"transform_fingerprint").unwrap(),if drift=="transform"{"fixture-changed"}else{"off"});
                let expected=if drift=="baseline"{&altered_baseline}else{&original_baseline};
                assert_eq!(read_unique(&db,"SELECT data FROM main.wps_base WHERE path=?1 LIMIT 2",logical).unwrap().as_deref(),Some(expected.as_str()));
                assert_eq!(db.query_row("SELECT COUNT(*) FROM main.wps_meta WHERE key=?1",[KEY],|r|r.get::<_,i64>(0)).unwrap(),1);
                // Correct just the synthetic drift, not the pending intent.
                match drift {
                    "binding"=>assert_eq!(db.execute("UPDATE main.wps_meta SET value=?1 WHERE key='binding'",[&binding]).unwrap(),1),
                    "transform"=>assert_eq!(db.execute("UPDATE main.wps_meta SET value='off' WHERE key='transform_fingerprint'",[]).unwrap(),1),
                    "baseline"=>assert_eq!(db.execute("UPDATE main.wps_base SET data=?1 WHERE path=?2",params![original_baseline,logical]).unwrap(),1),
                    _=>unreachable!(),
                }
            }
            let db=open();
            let loaded=Intent::load(&db).unwrap().unwrap();
            assert_eq!(serde_json::to_string(&loaded).unwrap(),committed);
            assert_eq!(pending(&db).unwrap().as_deref(),Some(committed.as_str()));
            assert_eq!(read_unique(&db,"SELECT data FROM main.wps_base WHERE path=?1 LIMIT 2",logical).unwrap().as_deref(),Some(original_baseline.as_str()));
        }
    }
}
