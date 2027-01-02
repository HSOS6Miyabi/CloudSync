use super::*;

const SCOPE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Clone)]
struct IntentRow {
    path: String,
    scope: String,
    group: i64,
    parent: i64,
    remote_id: i64,
    remote_ver: i64,
    remote_name: String,
    base_data: String,
    local_key: String,
    full_key: String,
    hash: String,
    size: u64,
    nonce: String,
    phase: String,
    receipt: Option<String>,
}

fn baseline_for(row: &IntentRow) -> Baseline {
    Baseline {
        upload_revision: None,
        stored_codec: None,
        kind: "file".into(),
        hash: row.hash.clone(),
        size: row.size,
        local_mtime: 1,
        local_file_key: row.local_key.clone(),
        group_id: row.group,
        remote_id: row.remote_id,
        parent_id: row.parent,
        remote_name: row.remote_name.clone(),
        fver: row.remote_ver,
        remote_mtime: 2,
        remote_size: row.size,
        fsha: "c".repeat(40),
    }
}

fn refresh_base_data(row: &mut IntentRow) {
    row.base_data = serde_json::to_string(&baseline_for(row)).unwrap();
}

fn row(n: u64) -> IntentRow {
    let remote_id = 10 + n as i64;
    let mut result = IntentRow {
        path: format!("root/tree/file-{n}"),
        scope: SCOPE.into(),
        group: 1,
        parent: 2,
        remote_id,
        remote_ver: 4,
        remote_name: format!("file-{n}"),
        base_data: String::new(),
        local_key: format!("1:{remote_id}"),
        full_key: format!("{:016x}:{:032x}", n + 1, n + 101),
        hash: "b".repeat(64),
        size: 5,
        nonce: format!("{:032x}", n + 1),
        phase: "armed-unknown".into(),
        receipt: None,
    };
    refresh_base_data(&mut result);
    result
}

fn fresh_db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "PRAGMA synchronous=FULL;
         CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT);
         CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;",
    )
    .unwrap();
    db.execute_batch(LOCAL_RECYCLE_SHIELD_DDL).unwrap();
    db.execute("INSERT INTO wps_meta VALUES('binding',?1)", [SCOPE])
        .unwrap();
    db
}

fn insert_row(db: &Connection, row: &IntentRow) {
    db.execute(
        "INSERT INTO main.wps_base(path,data) VALUES(?1,?2)",
        params![row.path, row.base_data],
    )
    .unwrap();
    db.execute(
        "INSERT INTO main.wps_local_recycle_intent_v1
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![
            row.path,
            row.scope,
            row.group,
            row.parent,
            row.remote_id,
            row.remote_ver,
            row.remote_name,
            row.base_data,
            row.local_key,
            row.full_key,
            row.hash,
            row.size,
            row.nonce,
            row.phase,
            row.receipt,
        ],
    )
    .unwrap();
}

#[test]
fn load_rejects_temp_shadow_of_intent() {
    let db = fresh_db();
    insert_row(&db, &row(1));
    let temp_ddl = LOCAL_RECYCLE_SHIELD_DDL.replace("CREATE TABLE", "CREATE TEMP TABLE");
    db.execute_batch(&temp_ddl).unwrap();

    assert!(LocalRecycleShield::load(&db).is_err());
}

#[test]
fn load_rejects_main_trigger_on_intent() {
    let db = fresh_db();
    insert_row(&db, &row(1));
    db.execute_batch(
        "CREATE TRIGGER main.wps_recycle_test_trigger
         BEFORE INSERT ON wps_local_recycle_intent_v1 BEGIN SELECT 1; END;",
    )
    .unwrap();

    assert!(LocalRecycleShield::load(&db).is_err());
}

#[test]
fn load_rejects_duplicate_intent_identity_keys() {
    for duplicate in ["full_key", "nonce", "local_key", "provider_id", "provider_name"] {
        let db = fresh_db();
        let first = row(1);
        let mut second = row(2);
        match duplicate {
            "full_key" => second.full_key = first.full_key.clone(),
            "nonce" => second.nonce = first.nonce.clone(),
            "local_key" => second.local_key = first.local_key.clone(),
            "provider_id" => {
                second.group = first.group;
                second.remote_id = first.remote_id;
            }
            "provider_name" => {
                second.group = first.group;
                second.parent = first.parent;
                second.remote_name = first.remote_name.clone();
            }
            _ => unreachable!(),
        }
        refresh_base_data(&mut second);
        insert_row(&db, &first);
        insert_row(&db, &second);

        assert!(
            LocalRecycleShield::load(&db).is_err(),
            "duplicate {duplicate} was accepted"
        );
    }
}

#[test]
fn load_rejects_orphan_restore_history() {
    let db = fresh_db();
    let orphan = row(1);
    insert_row_base_only(&db, &orphan);
    db.execute_batch(recycle_restore::DDL).unwrap();
    db.execute(
        "INSERT INTO main.wps_local_restore_verified_v1
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            orphan.path,
            orphan.scope,
            orphan.nonce,
            "e".repeat(64),
            orphan.group,
            orphan.parent,
            orphan.remote_id,
            orphan.remote_ver,
            orphan.remote_name,
            orphan.local_key,
            orphan.full_key,
            orphan.hash,
            orphan.size,
            orphan.base_data,
        ],
    )
    .unwrap();

    assert!(LocalRecycleShield::load(&db).is_err());
}

fn insert_row_base_only(db: &Connection, row: &IntentRow) {
    db.execute(
        "INSERT INTO main.wps_base(path,data) VALUES(?1,?2)",
        params![row.path, row.base_data],
    )
    .unwrap();
}

#[test]
fn load_allows_one_valid_intent_row() {
    let db = fresh_db();
    let valid = row(1);
    insert_row(&db, &valid);

    assert!(require_resolved_journals(&db).unwrap_err().to_string().contains("local recycle recovery pending"));
    let shield = LocalRecycleShield::load(&db).unwrap();
    assert!(shield.active());
    assert!(shield.direct.contains(&valid.path));
    assert!(shield.target("elsewhere", valid.group, valid.parent, "renamed", valid.remote_id));
}

// Existing v1 rows only: this models persisted observations, not a real
// Shell restore, provider acknowledgement, or permission to retire a shield.
fn observed_restore_db() -> (Connection, IntentRow) {
    let db = fresh_db();
    let mut observed = row(1);
    observed.phase = "observed-current-only".into();
    observed.receipt = Some("e".repeat(64));
    insert_row(&db, &observed);
    db.execute_batch(recycle_restore::DDL).unwrap();
    assert_eq!(db.execute(
        "INSERT INTO main.wps_local_restore_verified_v1
         SELECT path,scope,nonce,receipt_digest,group_id,parent_id,remote_id,
                remote_ver,remote_name,local_key,full_key,hash,size,base_data
         FROM main.wps_local_recycle_intent_v1 WHERE path=?1",
        [&observed.path],
    ).unwrap(), 1);
    (db, observed)
}

#[test]
fn persisted_exact_restore_history_is_audit_only_and_never_retires_intent() {
    let (db, observed) = observed_restore_db();
    for _ in 0..2 {
        assert!(recycle_restore::check_history(&db).unwrap());
        let shield = LocalRecycleShield::load(&db).unwrap();
        assert!(shield.active());
        assert!(shield.path_direct(&observed.path));
        assert!(shield.target("other", observed.group, observed.parent, "renamed", observed.remote_id));
        assert!(require_resolved_journals(&db).unwrap_err().to_string().contains("local recycle recovery pending"));
        let saved: (String, Option<String>, String) = db.query_row(
            "SELECT phase,receipt_digest,base_data FROM main.wps_local_recycle_intent_v1 WHERE path=?1",
            [&observed.path], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).unwrap();
        assert_eq!(saved, (observed.phase.clone(), observed.receipt.clone(), observed.base_data.clone()));
        assert_eq!(db.query_row("SELECT data FROM main.wps_base WHERE path=?1",
            [&observed.path], |r| r.get::<_,String>(0)).unwrap(), observed.base_data);
    }
}

#[test]
fn persisted_restore_history_refuses_each_identity_or_prior_baseline_mismatch() {
    // Each fixed mutation is evaluated on a separate in-memory fixture.
    // No OS path, provider, or real user content is involved.
    for sql in [
        "UPDATE main.wps_local_restore_verified_v1 SET path='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET scope='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET nonce='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET receipt_digest='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET group_id=99",
        "UPDATE main.wps_local_restore_verified_v1 SET parent_id=99",
        "UPDATE main.wps_local_restore_verified_v1 SET remote_id=99",
        "UPDATE main.wps_local_restore_verified_v1 SET remote_ver=99",
        "UPDATE main.wps_local_restore_verified_v1 SET remote_name='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET local_key='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET full_key='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET hash='different'",
        "UPDATE main.wps_local_restore_verified_v1 SET size=99",
        "UPDATE main.wps_local_restore_verified_v1 SET base_data='different'",
        "UPDATE main.wps_local_recycle_intent_v1 SET phase='armed-unknown',receipt_digest=NULL",
        "UPDATE main.wps_base SET data='different'",
        "DELETE FROM main.wps_base",
        "DELETE FROM main.wps_local_recycle_intent_v1",
    ] {
        let (db, _) = observed_restore_db();
        assert_eq!(db.execute(sql, []).unwrap(), 1);
        assert!(recycle_restore::check_history(&db).is_err(), "{sql}");
        assert!(LocalRecycleShield::load(&db).is_err(), "{sql}");
        assert!(require_resolved_journals(&db).is_err(), "{sql}");
        assert_eq!(db.query_row("SELECT COUNT(*) FROM main.wps_local_restore_verified_v1",
            [], |r| r.get::<_,i64>(0)).unwrap(), 1);
    }
}
