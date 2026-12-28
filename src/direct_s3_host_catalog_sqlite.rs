// Detached local transaction contract for a future explicitly enrolled Direct S3 host.
// No path opener or provider operation exists here. The caller must own a dedicated
// private SQLite connection and independently authenticate/fence the host and head.
// An observed receipt is not permission to perform a remote write or migration.
use crate::direct_s3_host_catalog_contract::{
    Catalog, FreshDraft, FreshSplit, HostSnapshot, ObservedSplitHead,
};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, DropBehavior, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

const MAX_RECORD: usize = 16 * 1024 * 1024;
const META: &str = "CREATE TABLE cs_s3_catalog_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),owner_raw BLOB NOT NULL,owner_digest TEXT NOT NULL,catalog_raw BLOB NOT NULL,catalog_digest TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0))";
const PENDING: &str = "CREATE TABLE cs_s3_pending_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),operation TEXT NOT NULL,prior_digest TEXT NOT NULL,prior_generation INTEGER NOT NULL CHECK(prior_generation>=0),draft_raw BLOB NOT NULL,draft_digest TEXT NOT NULL)";
const RECEIPTS: &str = "CREATE TABLE cs_s3_receipt_v1(operation TEXT PRIMARY KEY,record_raw BLOB NOT NULL,record_digest TEXT NOT NULL) WITHOUT ROWID";

fn hash(raw: &[u8]) -> String { blake3::hash(raw).to_hex().to_string() }
fn digest_text(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    ensure!(!raw.is_empty() && raw.len() <= MAX_RECORD, "dedicated catalog value extent");
    Ok(raw)
}
fn checked_raw(raw: &[u8], seal: &str) -> Result<()> {
    ensure!(!raw.is_empty() && raw.len() <= MAX_RECORD && digest_text(seal) && hash(raw) == seal,
        "dedicated catalog raw/digest mismatch");
    Ok(())
}
fn no_attach_or_temp_objects(db: &Connection) -> Result<()> {
    let mut s = db.prepare("PRAGMA database_list")?;
    let rows = s.query_map([], |r| r.get::<_, String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(rows.iter().any(|n| n == "main") && rows.iter().all(|n| n == "main" || n == "temp"),
        "dedicated catalog connection has attached database");
    let temp: i64 = db.query_row("SELECT count(*) FROM sqlite_temp_master", [], |r| r.get(0))?;
    ensure!(temp == 0, "dedicated catalog connection has TEMP objects");
    let writable: i64 = db.query_row("PRAGMA writable_schema", [], |r| r.get(0))?;
    ensure!(writable == 0, "dedicated catalog writable_schema enabled");
    Ok(())
}
fn schema(db: &Connection, empty: bool) -> Result<()> {
    no_attach_or_temp_objects(db)?;
    let count: i64 = db.query_row("SELECT count(*) FROM main.sqlite_master", [], |r| r.get(0))?;
    if empty { ensure!(count == 0, "refuse initialization of nonempty database"); return Ok(()); }
    ensure!(count == 3, "dedicated catalog unexpected schema objects");
    // Bound dynamic SQLite types and byte extents before allocating Rust Strings.
    let invalid: i64 = db.query_row("SELECT count(*) FROM main.sqlite_master WHERE
        typeof(type)!='text' OR length(CAST(type AS BLOB)) NOT BETWEEN 1 AND 16
        OR typeof(name)!='text' OR length(CAST(name AS BLOB)) NOT BETWEEN 1 AND 128
        OR typeof(tbl_name)!='text' OR length(CAST(tbl_name AS BLOB)) NOT BETWEEN 1 AND 128
        OR typeof(sql)!='text' OR length(CAST(sql AS BLOB)) NOT BETWEEN 1 AND 1024",
        [], |r| r.get(0))?;
    ensure!(invalid == 0, "dedicated catalog schema text extent/type");
    let mut s = db.prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_master ORDER BY name LIMIT 4")?;
    let rows = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
        r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let expected = [("cs_s3_catalog_v1", META), ("cs_s3_pending_v1", PENDING),
        ("cs_s3_receipt_v1", RECEIPTS)];
    ensure!(rows.len() == expected.len(), "dedicated catalog unexpected schema objects");
    for ((typ, name, table, sql), (want, ddl)) in rows.iter().zip(expected) {
        ensure!(typ == "table" && name == want && table == want && sql.as_deref() == Some(ddl),
            "dedicated catalog schema not qualified");
    }
    Ok(())
}
fn writable(db: &Connection) -> Result<()> {
    ensure!(db.is_autocommit(), "dedicated catalog outer transaction not permitted");
    let sync: i64 = db.query_row("PRAGMA main.synchronous", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    ensure!(sync >= 2 && matches!(journal.as_str(), "delete" | "truncate" | "persist" | "wal"),
        "dedicated catalog requires durable SQLite FULL journal");
    Ok(())
}
fn write_tx<T>(db: &mut Connection, action: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
    writable(db)?;
    let mut tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match action(&tx) {
        Ok(value) => {
            tx.set_drop_behavior(DropBehavior::Ignore);
            tx.commit().context("dedicated catalog commit outcome uncertain; inspect, do not retry")?;
            Ok(value)
        }
        Err(error) => {
            tx.set_drop_behavior(DropBehavior::Ignore);
            match tx.rollback() {
                Ok(()) => Err(error.context("dedicated catalog rolled back")),
                Err(rollback) => Err(error.context(format!(
                    "dedicated catalog rollback outcome uncertain: {rollback}; discard connection, inspect, do not retry"))),
            }
        }
    }
}
fn read_tx<T>(db: &Connection, action: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
    ensure!(db.is_autocommit(), "dedicated catalog outer transaction not permitted");
    let mut tx = db.unchecked_transaction()?;
    let result = action(&tx);
    tx.set_drop_behavior(DropBehavior::Ignore);
    tx.rollback().context("dedicated catalog read snapshot close uncertain; discard connection")?;
    result
}

// Persist only this exact canonical serialization, not a deserialized authority.
// Cold reconstruction below is checked against an independently supplied current host.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CatalogValue { raw: Vec<u8>, seal: String, generation: i64 }
fn catalog_value(host: &HostSnapshot, catalog: &Catalog) -> Result<CatalogValue> {
    let seal = catalog.sealed_digest(host)?;
    let raw = bytes(catalog)?;
    checked_raw(&raw, &seal)?;
    let json: serde_json::Value = serde_json::from_slice(&raw)?;
    let generation = i64::try_from(json.get("generation").and_then(|v| v.as_u64())
        .context("catalog generation missing")?).context("catalog generation exceeds SQLite integer")?;
    Ok(CatalogValue { raw, seal, generation })
}
fn owner_value(host: &HostSnapshot) -> Result<(Vec<u8>, String)> {
    let raw = bytes(host)?;
    let seal = hash(&raw);
    Ok((raw, seal))
}
fn stored_baseline(db: &Connection, host: &HostSnapshot) -> Result<CatalogValue> {
    let (owner_raw, owner_digest) = owner_value(host)?;
    let count: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_catalog_v1", [], |r| r.get(0))?;
    ensure!(count == 1, "dedicated catalog singleton missing");
    let bounded: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_catalog_v1 WHERE slot=1
        AND typeof(owner_raw)='blob' AND length(owner_raw) BETWEEN 1 AND ?1
        AND typeof(catalog_raw)='blob' AND length(catalog_raw) BETWEEN 1 AND ?1
        AND typeof(owner_digest)='text' AND length(CAST(owner_digest AS BLOB))=64
        AND typeof(catalog_digest)='text' AND length(CAST(catalog_digest AS BLOB))=64
        AND typeof(generation)='integer' AND generation>=0", [MAX_RECORD as i64], |r| r.get(0))?;
    ensure!(bounded == 1, "dedicated catalog stored extent/type");
    let row: (Vec<u8>, String, Vec<u8>, String, i64) = db.query_row(
        "SELECT owner_raw,owner_digest,catalog_raw,catalog_digest,generation FROM main.cs_s3_catalog_v1 WHERE slot=1",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    checked_raw(&row.0, &row.1)?;
    checked_raw(&row.2, &row.3)?;
    ensure!(row.0 == owner_raw && row.1 == owner_digest, "dedicated catalog owner/revision/prior changed");
    Ok(CatalogValue { raw: row.2, seal: row.3, generation: row.4 })
}

fn exact_baseline(db: &Connection, host: &HostSnapshot, expected: &CatalogValue) -> Result<(Vec<u8>, String)> {
    ensure!(&stored_baseline(db, host)? == expected, "dedicated catalog owner/revision/prior changed");
    owner_value(host)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Review {
    operation: String,
    prior_digest: String,
    prior_generation: i64,
    draft_raw: Vec<u8>,
    draft_digest: String,
}
fn draft_review(host: &HostSnapshot, prior: &CatalogValue, selected: &FreshSplit, operation: &str) -> Result<Review> {
    ensure!(digest_text(operation), "invalid explicit operation identity");
    let raw = bytes(&("direct-s3-local-intent-v1", operation, host, &prior.seal, prior.generation, selected))?;
    Ok(Review { operation: operation.to_owned(), prior_digest: prior.seal.clone(),
        prior_generation: prior.generation, draft_digest: hash(&raw), draft_raw: raw })
}
fn pending(db: &Connection) -> Result<Option<Review>> {
    let count: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_pending_v1", [], |r| r.get(0))?;
    let bounded: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_pending_v1 WHERE slot=1
        AND typeof(operation)='text' AND length(CAST(operation AS BLOB))=64
        AND typeof(prior_digest)='text' AND length(CAST(prior_digest AS BLOB))=64
        AND typeof(draft_digest)='text' AND length(CAST(draft_digest AS BLOB))=64
        AND typeof(prior_generation)='integer' AND prior_generation>=0
        AND typeof(draft_raw)='blob' AND length(draft_raw) BETWEEN 1 AND ?1",
        [MAX_RECORD as i64], |r| r.get(0))?;
    ensure!((count == 0 || count == 1) && bounded == count, "pending stored extent/type");
    let value: Option<Review> = db.query_row(
        "SELECT operation,prior_digest,prior_generation,draft_raw,draft_digest FROM main.cs_s3_pending_v1 WHERE slot=1",
        [], |r| Ok(Review { operation: r.get(0)?, prior_digest: r.get(1)?, prior_generation: r.get(2)?,
            draft_raw: r.get(3)?, draft_digest: r.get(4)? })).optional()?;
    ensure!(count == if value.is_some() { 1 } else { 0 }, "unexpected pending shape");
    if let Some(v) = &value {
        ensure!(digest_text(&v.operation) && digest_text(&v.prior_digest) && v.prior_generation >= 0,
            "invalid pending identity");
        checked_raw(&v.draft_raw, &v.draft_digest)?;
    }
    Ok(value)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    operation: String,
    owner_digest: String,
    draft_digest: String,
    prior_catalog_digest: String,
    prior_generation: i64,
    next_catalog_digest: String,
    next_generation: i64,
    observed_digest: String,
}
fn read_receipt(db: &Connection, operation: &str) -> Result<Option<Receipt>> {
    ensure!(digest_text(operation), "invalid receipt operation");
    let count: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_receipt_v1 WHERE operation=?1",
        [operation], |r| r.get(0))?;
    if count == 0 { return Ok(None); }
    let bounded: i64 = db.query_row("SELECT count(*) FROM main.cs_s3_receipt_v1 WHERE operation=?1
        AND typeof(operation)='text' AND length(CAST(operation AS BLOB))=64
        AND typeof(record_digest)='text' AND length(CAST(record_digest AS BLOB))=64
        AND typeof(record_raw)='blob' AND length(record_raw) BETWEEN 1 AND ?2",
        params![operation,MAX_RECORD as i64], |r| r.get(0))?;
    ensure!(count == 1 && bounded == 1, "receipt stored extent/type");
    let stored: Option<(Vec<u8>, String)> = db.query_row(
        "SELECT record_raw,record_digest FROM main.cs_s3_receipt_v1 WHERE operation=?1",
        [operation], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let Some((raw, seal)) = stored else { return Ok(None); };
    checked_raw(&raw, &seal)?;
    let receipt: Receipt = serde_json::from_slice(&raw)?;
    ensure!(receipt.operation == operation && bytes(&receipt)? == raw
        && [&receipt.owner_digest, &receipt.draft_digest, &receipt.prior_catalog_digest,
            &receipt.next_catalog_digest, &receipt.observed_digest].iter().all(|s| digest_text(s))
        && receipt.prior_generation >= 0 && receipt.prior_generation.checked_add(1) == Some(receipt.next_generation),
        "invalid exact receipt");
    Ok(Some(receipt))
}

fn initialize(db: &mut Connection, host: &HostSnapshot) -> Result<Catalog> {
    let catalog = Catalog::empty_draft(host)?;
    let value = catalog_value(host, &catalog)?;
    let (owner_raw, owner_digest) = owner_value(host)?;
    write_tx(db, |tx| {
        schema(tx, true)?;
        for ddl in [META, PENDING, RECEIPTS] { tx.execute_batch(ddl)?; }
        ensure!(tx.execute("INSERT INTO main.cs_s3_catalog_v1 VALUES(1,?1,?2,?3,?4,?5)",
            params![owner_raw,owner_digest,value.raw,value.seal,value.generation])? == 1, "catalog init row");
        schema(tx, false)?;
        exact_baseline(tx, host, &value)?;
        Ok(())
    })?;
    Ok(catalog)
}

// Explicit local intent only: future caller must prove actual absence and
// authorization before invoking. This records the model input, not a provider probe.
fn begin(db: &mut Connection, expected: &HostSnapshot, current: &HostSnapshot, catalog: &Catalog,
    expected_digest: &str, selected: &FreshSplit, prior_head: Option<&ObservedSplitHead>, operation: &str) -> Result<Review> {
    let value = catalog_value(current, catalog)?;
    FreshDraft::plan(expected, current, catalog, expected_digest, selected.clone(), prior_head)?;
    let review = draft_review(current, &value, selected, operation)?;
    write_tx(db, |tx| {
        schema(tx, false)?;
        exact_baseline(tx, current, &value)?;
        ensure!(pending(tx)?.is_none() && read_receipt(tx, operation)?.is_none(), "pending or operation already exists; no replay");
        ensure!(tx.execute("INSERT INTO main.cs_s3_pending_v1 VALUES(1,?1,?2,?3,?4,?5)",
            params![review.operation,review.prior_digest,review.prior_generation,review.draft_raw,review.draft_digest])? == 1,
            "pending insert failed");
        ensure!(pending(tx)?.as_ref() == Some(&review), "pending readback");
        Ok(())
    })?;
    Ok(review)
}

fn inspect_pending(db: &Connection, current: &HostSnapshot, catalog: &Catalog) -> Result<Option<Review>> {
    let value = catalog_value(current, catalog)?;
    read_tx(db, |tx| {
        schema(tx, false)?;
        exact_baseline(tx, current, &value)?;
        let p = pending(tx)?;
        if let Some(v) = &p { ensure!(v.prior_digest == value.seal && v.prior_generation == value.generation,
            "pending predecessor changed"); }
        Ok(p)
    })
}

fn settle(db: &mut Connection, current: &HostSnapshot, catalog: &Catalog, selected: &FreshSplit,
    reviewed: &Review, observed: &ObservedSplitHead, before_commit: impl FnOnce() -> Result<()>,
    after_commit: impl FnOnce() -> Result<()>) -> Result<(Catalog, Receipt)> {
    let prior = catalog_value(current, catalog)?;
    // Reconstruct only the exact historical draft already reviewed and persisted.
    // None here records that draft's historical observation, not current absence.
    let draft = FreshDraft::plan(current, current, catalog, &reviewed.prior_digest, selected.clone(), None)?;
    let wanted = draft_review(current, &prior, selected, &reviewed.operation)?;
    ensure!(&wanted == reviewed, "reviewed operation/owner/selection mismatch");
    let delta = draft.observed_commit_delta(current, catalog, selected, observed)?;
    let next = catalog_value(current, &delta.next)?;
    ensure!(delta.expected_catalog_digest == prior.seal && delta.next_digest == next.seal
        && prior.generation.checked_add(1) == Some(next.generation), "invalid catalog CAS delta");
    let observed_digest = hash(&bytes(observed)?);
    let receipt = write_tx(db, |tx| {
        schema(tx, false)?;
        let (owner_raw, owner_digest) = exact_baseline(tx, current, &prior)?;
        ensure!(pending(tx)?.as_ref() == Some(reviewed) && read_receipt(tx, &reviewed.operation)?.is_none(),
            "pending exact CAS or receipt mismatch; no replay");
        let receipt = Receipt { operation: reviewed.operation.clone(), owner_digest: owner_digest.clone(),
            draft_digest: reviewed.draft_digest.clone(), prior_catalog_digest: prior.seal.clone(),
            prior_generation: prior.generation, next_catalog_digest: next.seal.clone(),
            next_generation: next.generation, observed_digest: observed_digest.clone() };
        let raw_receipt = bytes(&receipt)?;
        let seal_receipt = hash(&raw_receipt);
        ensure!(tx.execute("UPDATE main.cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=?3
            WHERE slot=1 AND owner_raw=?4 AND owner_digest=?5 AND catalog_raw=?6 AND catalog_digest=?7 AND generation=?8",
            params![next.raw,next.seal,next.generation,owner_raw,owner_digest,prior.raw,prior.seal,prior.generation])? == 1,
            "catalog compare-and-set failed");
        ensure!(tx.execute("INSERT INTO main.cs_s3_receipt_v1 VALUES(?1,?2,?3)",
            params![reviewed.operation,raw_receipt,seal_receipt])? == 1, "receipt insert failed");
        ensure!(tx.execute("DELETE FROM main.cs_s3_pending_v1 WHERE slot=1 AND operation=?1 AND prior_digest=?2
            AND prior_generation=?3 AND draft_raw=?4 AND draft_digest=?5",
            params![reviewed.operation,reviewed.prior_digest,reviewed.prior_generation,reviewed.draft_raw,reviewed.draft_digest])? == 1,
            "pending compare-and-clear failed");
        exact_baseline(tx, current, &next)?;
        ensure!(pending(tx)?.is_none() && read_receipt(tx, &reviewed.operation)?.as_ref() == Some(&receipt),
            "settlement readback mismatch");
        before_commit()?;
        Ok(receipt)
    })?;
    after_commit().context("dedicated catalog committed result uncertain; inspect exact receipt, do not retry")?;
    Ok((delta.next, receipt))
}

// An absent pending alone proves nothing. Check exact receipt, expected historical
// review identity, current catalog and supplied current authenticated head together.
// Future caller must obtain that observation itself without a write probe.
fn inspect_committed(db: &Connection, current: &HostSnapshot, catalog: &Catalog, reviewed: &Review,
    observed: &ObservedSplitHead) -> Result<Option<Receipt>> {
    checked_raw(&reviewed.draft_raw, &reviewed.draft_digest)?;
    ensure!(digest_text(&reviewed.operation) && digest_text(&reviewed.prior_digest) && reviewed.prior_generation >= 0,
        "invalid reviewed receipt identity");
    let value = catalog_value(current, catalog)?;
    let observed_digest = hash(&bytes(observed)?);
    read_tx(db, |tx| {
        schema(tx, false)?;
        let (_, owner_digest) = exact_baseline(tx, current, &value)?;
        let Some(r) = read_receipt(tx, &reviewed.operation)? else { return Ok(None); };
        ensure!(r.owner_digest == owner_digest && r.draft_digest == reviewed.draft_digest
            && r.prior_catalog_digest == reviewed.prior_digest && r.prior_generation == reviewed.prior_generation
            && r.next_catalog_digest == value.seal && r.next_generation == value.generation
            && r.observed_digest == observed_digest && pending(tx)?.is_none(),
            "receipt is not exact current reviewed commit");
        Ok(Some(r))
    })
}

// A successful decode is a local observation only, never permission for a
// provider submission. Receipt qualification and pending read are in one snapshot.
struct ColdInspection {
    catalog: Catalog,
    pending: Option<Review>,
    committed: Option<Receipt>,
}
fn cold_inspect(db: &Connection, current: &HostSnapshot,
    reviewed: Option<(&Review, &ObservedSplitHead)>) -> Result<ColdInspection> {
    read_tx(db, |tx| {
        schema(tx, false)?;
        let stored = stored_baseline(tx, current)?;
        let catalog = Catalog::recover_cold(current, &stored.raw, &stored.seal, stored.generation)?;
        let p = pending(tx)?;
        if let Some(v) = &p {
            ensure!(v.prior_digest == stored.seal && v.prior_generation == stored.generation,
                "cold pending predecessor changed");
            // Recover only a candidate shape, not an owner or remote observation.
            let (_domain, _op, _host, _prior, _gen, selected):
                (serde::de::IgnoredAny, serde::de::IgnoredAny, serde::de::IgnoredAny,
                 serde::de::IgnoredAny, serde::de::IgnoredAny, FreshSplit) =
                serde_json::from_slice(&v.draft_raw)?;
            ensure!(draft_review(current, &stored, &selected, &v.operation)? == *v,
                "cold pending canonical review mismatch");
            FreshDraft::plan(current, current, &catalog, &stored.seal, selected, None)?;
            ensure!(read_receipt(tx, &v.operation)?.is_none(), "cold pending already has receipt");
        }
        let committed = if let Some((review, observed)) = reviewed {
            checked_raw(&review.draft_raw, &review.draft_digest)?;
            ensure!(digest_text(&review.operation) && digest_text(&review.prior_digest)
                && review.prior_generation >= 0, "invalid cold reviewed identity");
            if let Some(r) = read_receipt(tx, &review.operation)? {
                let (_, owner_digest) = owner_value(current)?;
                ensure!(p.is_none() && r.owner_digest == owner_digest
                    && r.draft_digest == review.draft_digest && r.prior_catalog_digest == review.prior_digest
                    && r.prior_generation == review.prior_generation && r.next_catalog_digest == stored.seal
                    && r.next_generation == stored.generation && r.observed_digest == hash(&bytes(observed)?)
                    && catalog.contains_exact_head(current, observed)?, "cold receipt not exact current reviewed commit");
                Some(r)
            } else { None } // No receipt is not proof of absence or a retry permit.
        } else { None };
        Ok(ColdInspection { catalog, pending: p, committed })
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    fn h(c: char) -> String { c.to_string().repeat(64) }
    fn owner() -> HostSnapshot {
        HostSnapshot { binding_digest: h('a'), destination_digest: h('b'), root_identity_digest: h('c'),
            state_identity_digest: h('d'), owner_record_digest: h('e'), index_epoch_digest: h('f'),
            repo_id: h('1'), qualification_digest: h('2'), operator_root: "/fixture-private/".into(),
            selection_revision: 4, policy_revision: 5, split_revision: 6 }
    }
    fn selected(path: &str, id: char) -> FreshSplit {
        FreshSplit { path: path.into(), logical_id: h(id), source_identity_digest: h(id),
            logical_digest: h('3'), logical_bytes: 131_089, prepared_manifest_digest: h('4'), prepared_head_digest: h('5') }
    }
    fn observed(host: &HostSnapshot, s: &FreshSplit) -> ObservedSplitHead {
        ObservedSplitHead { key: format!(".cloudsync-direct/processor-v1/s3-split/{}/{}/{}/head",
            host.binding_digest,host.repo_id,s.logical_id), generation: 1, path: s.path.clone(),
            logical_id: s.logical_id.clone(), source_identity_digest: s.source_identity_digest.clone(),
            logical_digest: s.logical_digest.clone(), logical_bytes: s.logical_bytes, manifest_digest: s.prepared_manifest_digest.clone(),
            head_digest: s.prepared_head_digest.clone(), etag: "\"fixture-etag\"".into(), policy_revision: host.policy_revision, split_revision: host.split_revision }
    }
    struct Fixture { _temp: tempfile::TempDir, path: PathBuf }
    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let private = temp.path().join("dedicated");
            crate::managed_local_security::create_private(&private)?;
            let path = private.join("catalog.sqlite");
            let file = crate::managed_local_security::open_move_locked(&path,true)?;
            drop(file);
            crate::managed_local_security::private_file(&path)?;
            Ok(Self { _temp: temp, path })
        }
        fn writer(&self) -> Result<Connection> {
            let db = Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.pragma_update(None,"journal_mode","DELETE")?;
            db.pragma_update(None,"synchronous","FULL")?;
            Ok(db)
        }
        fn reader(&self) -> Result<Connection> {
            cold(&self.path)?;
            Ok(Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?)
        }
    }
    fn cold(path: &Path) -> Result<()> {
        for suffix in ["-wal","-shm","-journal"] {
            let side = PathBuf::from(format!("{}{suffix}",path.display()));
            ensure!(!side.try_exists()?, "unexpected synthetic sidecar");
        }
        Ok(())
    }
    fn ready(db: &mut Connection, host: &HostSnapshot, catalog: &Catalog, s: &FreshSplit, op: char) -> Result<Review> {
        begin(db, host, host, catalog, &catalog.sealed_digest(host)?, s, None, &h(op))
    }

    #[test]
    fn direct_s3_local_catalog_two_fresh_commits_and_readonly_reopen() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner();
        let a = selected("docs/a", '7');
        let b = selected("docs/b", '8');
        let mut db = f.writer()?;
        let empty = initialize(&mut db,&host)?;
        assert!(initialize(&mut db,&host).is_err());
        let p = ready(&mut db,&host,&empty,&a,'9')?;
        drop(db); cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        let ro = f.reader()?;
        assert_eq!(inspect_pending(&ro,&host,&empty)?.as_ref(),Some(&p));
        assert!(inspect_committed(&ro,&host,&empty,&p,&observed(&host,&a))?.is_none());
        drop(ro); cold(&f.path)?; assert_eq!(std::fs::read(&f.path)?,before);
        let mut db = f.writer()?;
        let (one,receipt) = settle(&mut db,&host,&empty,&a,&p,&observed(&host,&a),||Ok(()),||Ok(()))?;
        assert!(ready(&mut db,&host,&one,&a,'9').is_err());
        assert!(ready(&mut db,&host,&one,&b,'9').is_err());
        let next = ready(&mut db,&host,&one,&b,'a')?;
        let (two,second_receipt) = settle(&mut db,&host,&one,&b,&next,&observed(&host,&b),||Ok(()),||Ok(()))?;
        assert_eq!(receipt.next_generation,1); assert_eq!(second_receipt.next_generation,2);
        drop(db); cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        let ro = f.reader()?;
        assert!(inspect_pending(&ro,&host,&two)?.is_none());
        assert_eq!(inspect_committed(&ro,&host,&two,&next,&observed(&host,&b))?,Some(second_receipt));
        assert!(inspect_committed(&ro,&host,&two,&p,&observed(&host,&a)).is_err());
        drop(ro); cold(&f.path)?; assert_eq!(std::fs::read(&f.path)?,before);
        Ok(())
    }

    #[test]
    fn direct_s3_local_catalog_stale_owner_intent_and_head_hold() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner(); let a = selected("docs/a", '7');
        let mut db = f.writer()?; let empty = initialize(&mut db,&host)?;
        let p = ready(&mut db,&host,&empty,&a,'9')?;
        for i in 0..5 {
            let mut changed = host.clone();
            match i {0=>changed.owner_record_digest=h('8'),1=>changed.index_epoch_digest=h('8'),
                2=>changed.selection_revision+=1,3=>changed.policy_revision+=1,_=>changed.split_revision+=1}
            assert!(inspect_pending(&db,&changed,&empty).is_err());
            assert!(settle(&mut db,&changed,&empty,&a,&p,&observed(&changed,&a),||panic!("stale commit"),||Ok(())).is_err());
        }
        assert!(begin(&mut db,&host,&host,&empty,&h('8'),&a,None,&h('b')).is_err());
        let mut wrong_prior=p.clone(); wrong_prior.prior_digest=h('8');
        assert!(settle(&mut db,&host,&empty,&a,&wrong_prior,&observed(&host,&a),||panic!("wrong prior"),||Ok(())).is_err());
        let mut altered=p.clone(); altered.operation=h('b');
        assert!(settle(&mut db,&host,&empty,&a,&altered,&observed(&host,&a),||panic!("wrong operation"),||Ok(())).is_err());
        let mut wrong_head=observed(&host,&a);wrong_head.head_digest=h('9');
        assert!(settle(&mut db,&host,&empty,&a,&p,&wrong_head,||panic!("wrong head"),||Ok(())).is_err());
        assert_eq!(inspect_pending(&db,&host,&empty)?,Some(p.clone()));
        assert!(inspect_committed(&db,&host,&empty,&p,&observed(&host,&a))?.is_none());
        // Own synthetic corruption: reject oversized dynamic TEXT before String
        // allocation, restore exact original values to reach the next guard.
        let oversized = "a".repeat(4096);
        db.execute("UPDATE cs_s3_catalog_v1 SET owner_digest=?1 WHERE slot=1", [&oversized])?;
        let e=inspect_pending(&db,&host,&empty).err().context("oversized owner digest accepted")?;
        assert!(format!("{e:#}").contains("stored extent/type"));
        db.execute("UPDATE cs_s3_catalog_v1 SET owner_digest=?1 WHERE slot=1", [owner_value(&host)?.1])?;
        db.execute("UPDATE cs_s3_pending_v1 SET operation=?1 WHERE slot=1", [&oversized])?;
        let e=inspect_pending(&db,&host,&empty).err().context("oversized pending operation accepted")?;
        assert!(format!("{e:#}").contains("pending stored extent/type"));
        db.execute("UPDATE cs_s3_pending_v1 SET operation=?1 WHERE slot=1", [&p.operation])?;
        let head=observed(&host,&a);
        let (next,receipt)=settle(&mut db,&host,&empty,&a,&p,&head,||Ok(()),||Ok(()))?;
        db.execute("UPDATE cs_s3_receipt_v1 SET record_digest=?1 WHERE operation=?2", params![oversized,p.operation])?;
        let e=inspect_committed(&db,&host,&next,&p,&head).err().context("oversized receipt digest accepted")?;
        assert!(format!("{e:#}").contains("receipt stored extent/type"));
        db.execute("UPDATE cs_s3_receipt_v1 SET record_digest=?1 WHERE operation=?2", params![hash(&bytes(&receipt)?),p.operation])?;
        assert_eq!(inspect_committed(&db,&host,&next,&p,&head)?,Some(receipt));
        // Keep three table objects but make one schema SQL text oversized.
        let extra="x".repeat(2048);
        db.execute_batch(&format!("ALTER TABLE cs_s3_receipt_v1 ADD COLUMN {extra} TEXT;"))?;
        let e=inspect_pending(&db,&host,&next).err().context("oversized schema accepted")?;
        assert!(format!("{e:#}").contains("schema text extent/type"));
        Ok(())
    }

    #[test]
    fn direct_s3_local_catalog_checked_rollback_and_lost_result_no_replay() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner(); let a = selected("docs/a", '7');
        let mut db = f.writer()?; let empty = initialize(&mut db,&host)?;
        let p = ready(&mut db,&host,&empty,&a,'9')?;
        let head = observed(&host,&a);
        let reached = std::cell::Cell::new(false);
        let error=settle(&mut db,&host,&empty,&a,&p,&head,||{reached.set(true);anyhow::bail!("fixture before commit")},||panic!("rollback committed")).err().context("rollback unexpectedly succeeded")?;
        assert!(reached.get() && format!("{error:#}").contains("fixture before commit"));
        drop(db); cold(&f.path)?;
        let ro=f.reader()?;
        assert_eq!(inspect_pending(&ro,&host,&empty)?,Some(p.clone()));
        assert!(inspect_committed(&ro,&host,&empty,&p,&head)?.is_none());
        drop(ro); cold(&f.path)?;
        let prior=catalog_value(&host,&empty)?;
        let plan=FreshDraft::plan(&host,&host,&empty,&prior.seal,a.clone(),None)?;
        let expected=plan.observed_commit_delta(&host,&empty,&a,&head)?.next;
        let mut db=f.writer()?;
        let reached=std::cell::Cell::new(false);
        let error=settle(&mut db,&host,&empty,&a,&p,&head,||Ok(()),||{reached.set(true);anyhow::bail!("fixture result lost")}).err().context("lost result reported success")?;
        assert!(reached.get() && format!("{error:#}").contains("do not retry"));
        drop(db);cold(&f.path)?;
        let before=std::fs::read(&f.path)?;
        let ro=f.reader()?;
        assert!(inspect_pending(&ro,&host,&expected)?.is_none());
        assert!(inspect_committed(&ro,&host,&expected,&p,&head)?.is_some());
        drop(ro);cold(&f.path)?;assert_eq!(std::fs::read(&f.path)?,before);
        let mut db=f.writer()?;
        assert!(settle(&mut db,&host,&empty,&a,&p,&head,||panic!("replay reached commit"),||Ok(())).is_err());
        assert!(inspect_committed(&db,&host,&expected,&p,&head)?.is_some());
        Ok(())
    }
    #[test]
    fn direct_s3_local_catalog_cold_reconstruct_without_memory_and_corruption_hold() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner(); let selected = selected("docs/a", '7'); let head = observed(&host, &selected);
        let review = {
            let mut db = f.writer()?;
            let empty = initialize(&mut db, &host)?;
            ready(&mut db, &host, &empty, &selected, '9')?
        };
        cold(&f.path)?;
        {
            let before = std::fs::read(&f.path)?;
            let ro = f.reader()?;
            let recovered = cold_inspect(&ro, &host, Some((&review, &head)))?;
            assert_eq!(recovered.pending, Some(review.clone()));
            assert!(recovered.committed.is_none());
            assert_eq!(recovered.catalog, Catalog::empty_draft(&host)?);
            drop(ro); cold(&f.path)?; assert_eq!(std::fs::read(&f.path)?, before);
        }
        // No Catalog survives this scope, including the returned next value.
        {
            let ro = f.reader()?;
            let recovered = cold_inspect(&ro, &host, None)?;
            let old = recovered.catalog;
            drop(ro); cold(&f.path)?;
            let mut db = f.writer()?;
            let error = settle(&mut db, &host, &old, &selected, &review, &head,
                || Ok(()), || anyhow::bail!("fixture lost commit response"))
                .err().context("expected lost response")?;
            assert!(format!("{error:#}").contains("do not retry"));
        }
        cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        {
            let ro = f.reader()?;
            let recovered = cold_inspect(&ro, &host, Some((&review, &head)))?;
            assert!(recovered.pending.is_none());
            let receipt = recovered.committed.context("cold receipt absent")?;
            assert_eq!(receipt.next_generation, 1);
            assert_eq!(recovered.catalog.sealed_digest(&host)?, receipt.next_catalog_digest);
            let mut changed = host.clone(); changed.owner_record_digest = h('8');
            assert!(cold_inspect(&ro, &changed, Some((&review, &head))).is_err());
            let mut wrong = head.clone(); wrong.head_digest = h('9');
            assert!(cold_inspect(&ro, &host, Some((&review, &wrong))).is_err());
        }
        cold(&f.path)?; assert_eq!(std::fs::read(&f.path)?, before);
        let mut db = f.writer()?;
        let stored = stored_baseline(&db, &host)?;
        // Digest-only corruption, then canonical-sealed but inconsistent generation,
        // then valid-shaped content with wrong embedded owner scope.
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_digest=?1 WHERE slot=1", [h('8')])?;
        assert!(cold_inspect(&db, &host, Some((&review, &head))).is_err());
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_digest=?1,generation=2 WHERE slot=1", [&stored.seal])?;
        assert!(cold_inspect(&db, &host, None).is_err());
        let mut malformed: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        malformed["generation"] = 2.into();
        let bad = serde_json::to_vec(&malformed)?;
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2 WHERE slot=1", params![bad,hash(&bad)])?;
        assert!(cold_inspect(&db, &host, None).is_err());
        let mut wrong_scope: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        wrong_scope["host_scope"] = h('9').into();
        let bad = serde_json::to_vec(&wrong_scope)?;
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1", params![bad,hash(&bad)])?;
        assert!(cold_inspect(&db, &host, None).is_err());
        // Each malformed wire is correctly sealed. Reject before returning any
        // reconstructed model even when the attacker recalculates the digest.
        for (field, invalid) in [
            ("path", serde_json::Value::String("x".repeat(4097))),
            ("path", serde_json::Value::String("../escape".into())),
            ("logical_digest", serde_json::Value::String("a".repeat(65))),
            ("etag", serde_json::Value::String("x".repeat(257))),
            ("generation", serde_json::json!(2)),
            ("logical_bytes", serde_json::json!(-1)),
        ] {
            let mut wire: serde_json::Value = serde_json::from_slice(&stored.raw)?;
            wire["rows"]["docs/a"][field] = invalid;
            let bad = serde_json::to_vec(&wire)?;
            db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1",
                params![bad,hash(&bad)])?;
            assert!(cold_inspect(&db, &host, None).is_err(), "cold field accepted: {field}");
        }
        let mut wire: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        wire["generation"] = serde_json::json!(65_537);
        let bad = serde_json::to_vec(&wire)?;
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=65537 WHERE slot=1",
            params![bad,hash(&bad)])?;
        assert!(cold_inspect(&db, &host, None).is_err());
        // Duplicate path entries must be rejected while visiting rows, not
        // silently overwritten by the map (including identical row contents).
        let row = serde_json::to_string(&wire["rows"]["docs/a"])?;
        let raw = format!("{{\"host_scope\":{},\"generation\":1,\"rows\":{{\"docs/a\":{row},\"docs/a\":{row}}}}}",
            serde_json::to_string(&wire["host_scope"])?).into_bytes();
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1",
            params![raw,hash(&raw)])?;
        let err = cold_inspect(&db, &host, None).err().context("duplicate row accepted")?;
        assert!(format!("{err:#}").contains("cold row count, duplicate or path"));
        db.execute("UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=?3 WHERE slot=1",
            params![stored.raw, stored.seal, stored.generation])?;
        assert!(cold_inspect(&db, &host, Some((&review, &head)))?.committed.is_some());
        let mut wrong_review = review.clone(); wrong_review.draft_digest = h('8');
        assert!(cold_inspect(&db, &host, Some((&wrong_review, &head))).is_err());
        Ok(())
    }
}
