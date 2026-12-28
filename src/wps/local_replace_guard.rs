//! Conservative admission for the WPS ordinary-replace journal.
//! This guard never recovers, migrates or cleans an unresolved operation.
//! A row of either type (even a purported completion) requires a future
//! explicitly qualified recovery reader. Never interpret opaque row bytes.
use anyhow::{ensure,Result};
use rusqlite::Connection;
const PENDING:&str="wps_local_replace_pending_v1";
const RECEIPT:&str="wps_local_replace_receipt_v1";
// Exact schema anchor; only the separately qualified writer may create it.
// Occupied rows remain opaque to admission and always stop ordinary sync.
pub(super) const PENDING_DDL:&str="CREATE TABLE wps_local_replace_pending_v1(op TEXT PRIMARY KEY,path TEXT NOT NULL,epoch INTEGER NOT NULL CHECK(epoch>0),record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 65536)) WITHOUT ROWID";
pub(super) const RECEIPT_DDL:&str="CREATE TABLE wps_local_replace_receipt_v1(op TEXT PRIMARY KEY,epoch INTEGER NOT NULL CHECK(epoch>0),record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 65536)) WITHOUT ROWID";

#[derive(Debug)]
struct Occupied;
impl std::fmt::Display for Occupied{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("WPS local replacement recovery not enabled; original data and index retained")
    }
}
impl std::error::Error for Occupied{}

// Only a qualified exact nonempty schema maps to the existing closed
// startup/watch status. Detach and pin callers use require_clear directly;
// malformed schema or SQLite errors retain their original generic meaning.
pub(super) fn require_sync_clear(db:&Connection)->Result<()>{
    require_clear(db).map_err(|error|{
        if error.downcast_ref::<Occupied>().is_some(){
            super::startup::reconciliation_required("WPS local replacement recovery not enabled; original data and index retained")
        }else{error}
    })
}

// Called under the host workspace admission/instance lock. This is an
// observational read guard, not a SQLite or filesystem CAS against an
// unrelated external writer. It does not create or activate any schema.
pub(super) fn require_clear(db:&Connection)->Result<()>{
    if !qualified_schema(db)?{return Ok(())}
    let occupied:bool=db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.wps_local_replace_pending_v1)
           OR EXISTS(SELECT 1 FROM main.wps_local_replace_receipt_v1)",[],|r|r.get(0))?;
    if occupied{return Err(Occupied.into())}
    Ok(())
}
// Reuse exactly the same shape/trigger/shadow qualification while one
// admitted operation is active; this does NOT qualify the record itself.
pub(super) fn qualified_schema(db:&Connection)->Result<bool>{
    // Query only the reserved versioned namespace; no row data/credentials.
    // A temp shadow, alternate version, view, trigger or secondary index in
    // that namespace is not an empty journal. Always qualify exact main.
    let temp:bool=db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_temp_master
            WHERE lower(name) GLOB 'wps_local_replace_*' OR lower(tbl_name) GLOB 'wps_local_replace_*')",
        [],|r|r.get(0))?;
    ensure!(!temp,"WPS local replacement journal temporary schema is unknown; retained");
    let mut q=db.prepare(
        "SELECT CASE WHEN length(CAST(name AS BLOB))<=128 THEN name END,
                CASE WHEN length(CAST(type AS BLOB))<=16 THEN type END,
                CASE WHEN length(CAST(tbl_name AS BLOB))<=128 THEN tbl_name END,
                CASE WHEN length(CAST(sql AS BLOB))<=4096 THEN sql END
           FROM main.sqlite_master
           WHERE lower(name) GLOB 'wps_local_replace_*' OR lower(tbl_name) GLOB 'wps_local_replace_*'
           LIMIT 3")?;
    let mut rows=q.query([])?;
    let mut pending=false;let mut receipt=false;
    while let Some(row)=rows.next()?{
        let name:Option<String>=row.get(0)?;let ty:Option<String>=row.get(1)?;
        let table:Option<String>=row.get(2)?;let sql:Option<String>=row.get(3)?;
        ensure!(ty.as_deref()==Some("table")&&table==name,"WPS local replacement journal unknown object; retained");
        match name.as_deref(){
            Some(PENDING) if !pending&&sql.as_deref()==Some(PENDING_DDL)=>pending=true,
            Some(RECEIPT) if !receipt&&sql.as_deref()==Some(RECEIPT_DDL)=>receipt=true,
            _=>anyhow::bail!("WPS local replacement journal unknown version or schema; retained"),
        }
    }
    // Neither table exists: preserve original legacy behavior and data.
    if !pending&&!receipt{return Ok(false)}
    ensure!(pending&&receipt,"WPS local replacement journal incomplete; retained");
    // Existing baseline/meta triggers or temporary shadows would make a
    // future receipt unsafe. Only apply this extra guard when the reserved
    // journal schema is actually present; legacy databases remain unchanged.
    let shadow:bool=db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='trigger'
            AND lower(tbl_name) IN ('wps_base','wps_meta'))
         OR EXISTS(SELECT 1 FROM sqlite_temp_master
            WHERE lower(name) IN ('wps_base','wps_meta') OR lower(tbl_name) IN ('wps_base','wps_meta'))",
        [],|r|r.get(0))?;
    ensure!(!shadow,"WPS local replacement journal baseline shadow or trigger; retained");
    Ok(true)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn db()->Result<Connection>{Ok(Connection::open_in_memory()?)}
    fn both(db:&Connection)->Result<()>{
        // Tests alone create synthetic empty schemas.
        db.execute_batch(&format!("{PENDING_DDL};{RECEIPT_DDL};"))?;
        Ok(())
    }
    fn schema_count(db:&Connection)->Result<i64>{
        Ok(db.query_row("SELECT count(*) FROM main.sqlite_master",[],|r|r.get(0))?)
    }
    #[test]
    fn empty_legacy_and_exact_empty_schema_are_read_only()->Result<()>{
        let db=db()?;
        db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
            INSERT INTO wps_base VALUES('Team/file','legacy raw');
            CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        let count=schema_count(&db)?;let changes=db.total_changes();
        require_clear(&db)?;
        assert_eq!(schema_count(&db)?,count);assert_eq!(db.total_changes(),changes);
        both(&db)?;let count=schema_count(&db)?;let changes=db.total_changes();
        require_clear(&db)?;require_clear(&db)?;
        assert_eq!(schema_count(&db)?,count);assert_eq!(db.total_changes(),changes);
        assert_eq!(db.query_row("SELECT data FROM main.wps_base",[],|r|r.get::<_,String>(0))?,"legacy raw");
        Ok(())
    }
    #[test]
    fn partial_unknown_shadow_trigger_and_nonempty_journals_hold()->Result<()>{
        for ddl in [PENDING_DDL,RECEIPT_DDL,
            "CREATE TABLE wps_local_replace_pending_v2(op TEXT PRIMARY KEY)",
            "CREATE TABLE wps_local_replace_pending_v1(op TEXT PRIMARY KEY)",
            "CREATE VIEW wps_local_replace_pending_v1 AS SELECT 1",
            "CREATE TEMP TABLE wps_local_replace_receipt_v1(op TEXT PRIMARY KEY)"]{
            let db=db()?;db.execute_batch(ddl)?;
            assert!(require_clear(&db).is_err(),"{ddl}");
        }
        for extra in ["CREATE INDEX unknown_idx ON wps_local_replace_pending_v1(path)",
            "CREATE TRIGGER unknown_trigger AFTER INSERT ON wps_local_replace_pending_v1 BEGIN SELECT 1; END",
            "CREATE TEMP VIEW wps_base AS SELECT 1",
            "CREATE TABLE wps_base(path TEXT); CREATE TRIGGER unknown_baseline_trigger AFTER INSERT ON wps_base BEGIN SELECT 1; END",
            "CREATE TABLE wps_local_replace_pending_v2(op TEXT PRIMARY KEY)"]{
            let db=db()?;both(&db)?;db.execute_batch(extra)?;
            assert!(require_clear(&db).is_err(),"{extra}");
        }
        for pending in [true,false]{
            let db=db()?;both(&db)?;
            if pending{db.execute("INSERT INTO wps_local_replace_pending_v1 VALUES('op','Team/file',1,X'01')",[])?;}
            else{db.execute("INSERT INTO wps_local_replace_receipt_v1 VALUES('op',1,X'01')",[])?;}
            let changes=db.total_changes();
            assert!(require_clear(&db).is_err());
            assert_eq!(db.total_changes(),changes);
            let table=if pending{"main.wps_local_replace_pending_v1"}else{"main.wps_local_replace_receipt_v1"};
            assert_eq!(db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0))?,1);
        }
        Ok(())
    }
    #[test]
    fn occupied_only_maps_existing_sync_status_not_detach()->Result<()>{
        use crate::wps::startup::{self,Code,Fault,Stage};
        let db=db()?;
        require_sync_clear(&db)?;
        both(&db)?;require_sync_clear(&db)?;
        db.execute("INSERT INTO wps_local_replace_pending_v1 VALUES('op','Team/file',1,X'01')",[])?;
        let changes=db.total_changes();
        let err=require_sync_clear(&db).unwrap_err();
        let fault=err.downcast_ref::<Fault>().expect("existing sync fault");
        assert_eq!(fault.stage,Stage::Synchronization);
        assert_eq!(fault.code,Code::ReconciliationRequired);
        assert_eq!(startup::payload(*fault)["code"],"reconciliation-required");
        assert_eq!(startup::public_watch_failure(Stage::Synchronization,&err),"WPS watch stage synchronization (reconciliation-required)");
        let detach=require_clear(&db).unwrap_err();
        assert!(detach.downcast_ref::<Occupied>().is_some());
        assert!(detach.downcast_ref::<Fault>().is_none());
        assert_eq!(startup::public_watch_failure(Stage::CloudProvider,&detach),"WPS watch stage cloud-provider (cloud-provider-unavailable)");
        assert_eq!(db.total_changes(),changes);
        let receipt=Connection::open_in_memory()?;
        both(&receipt)?;receipt.execute("INSERT INTO wps_local_replace_receipt_v1 VALUES('op',1,X'01')",[])?;
        let err=require_sync_clear(&receipt).unwrap_err();
        assert_eq!(err.downcast_ref::<Fault>().map(|f|f.code),Some(Code::ReconciliationRequired));
        let unknown=Connection::open_in_memory()?;
        unknown.execute_batch("CREATE TABLE wps_local_replace_pending_v2(op TEXT)")?;
        let err=require_sync_clear(&unknown).unwrap_err();
        assert!(err.downcast_ref::<Occupied>().is_none()&&err.downcast_ref::<Fault>().is_none());
        Ok(())
    }
}
