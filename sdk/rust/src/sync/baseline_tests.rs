use super::*;

#[test]
fn baseline_tracks_only_committed_changes_on_the_same_syncer() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE sync_base(path TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE sync_pending(path TEXT PRIMARY KEY) WITHOUT ROWID;",
    )?;
    let temp = tempfile::tempdir()?;
    let mut syncer = Syncer {
        root_lease: root_lease::RootLease::open(&temp.path().canonicalize()?)?,
        root: PathBuf::new(),
        state: PathBuf::new(),
        work: PathBuf::new(),
        _state_lock: tempfile::tempfile()?,
        client: Arc::new(WpsClient::from_owned_loopback_fixture(&listener)?),
        scope: SyncScope::space(1),
        options: SyncOptions::default(),
        globs: GlobSetBuilder::new().build()?,
        db,
        baseline: BTreeMap::new(),
        pending_restore: BTreeSet::new(),
    };
    let mut item = Baseline::for_dir(&RemoteNode {
        group_id: 1,
        id: 5,
        parent_id: 0,
        kind: "dir".into(),
        name: "A%_".into(),
        size: 0,
        mtime: 0,
        fver: 0,
        fsha: String::new(),
    });
    let survivors = ["AXY/sub", "A%_0/sub", "a%_/sub"];
    for path in ["A%_", "A%_/sub", "A%_/sub/deep", "single"]
        .into_iter()
        .chain(survivors)
    {
        syncer.save_baseline(path, &item)?;
    }
    assert_eq!(syncer.baseline.len(), 7);
    item.remote_id = 6;
    syncer.save_baseline("single", &item)?;
    assert_eq!(syncer.baseline["single"].remote_id, 6);
    syncer.remove_baseline("single")?;
    assert!(!syncer.baseline.contains_key("single"));
    syncer.remove_baseline_tree("A%_")?;
    assert_eq!(syncer.baseline.len(), survivors.len());
    assert_eq!(syncer.baseline_len()?, survivors.len());
    for path in survivors {
        assert!(syncer.baseline.contains_key(path));
        syncer
            .db
            .query_row("SELECT 1 FROM sync_base WHERE path=?1", [path], |_| Ok(()))?;
    }

    syncer.mark_pending("restore")?;
    syncer.db.execute_batch(
        "CREATE TRIGGER fail_clear BEFORE DELETE ON sync_pending
        BEGIN SELECT RAISE(ABORT,'restore fault'); END;",
    )?;
    assert!(syncer.save_baseline("restore", &item).is_err());
    assert!(syncer.pending_restore.contains("restore"));
    assert!(!syncer.baseline.contains_key("restore"));
    assert_eq!(syncer.baseline_len()?, survivors.len());
    syncer.db.execute_batch("DROP TRIGGER fail_clear")?;
    syncer.save_baseline("restore", &item)?;
    assert!(!syncer.pending_restore.contains("restore"));
    assert_eq!(
        syncer
            .db
            .query_row("SELECT count(*) FROM sync_pending", [], |r| r
                .get::<_, i64>(0))?,
        0
    );

    syncer.db.execute_batch("PRAGMA query_only=ON")?;
    assert!(syncer.mark_pending("uncommitted").is_err());
    assert!(!syncer.pending_restore.contains("uncommitted"));
    assert!(syncer.save_baseline("new", &item).is_err());
    assert!(syncer.remove_baseline("AXY/sub").is_err());
    assert!(syncer.remove_baseline_tree("a%_").is_err());
    assert!(!syncer.baseline.contains_key("new"));
    assert!(syncer.baseline.contains_key("AXY/sub"));
    assert!(syncer.baseline.contains_key("a%_/sub"));
    Ok(())
}
