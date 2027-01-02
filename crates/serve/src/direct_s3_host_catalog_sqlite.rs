//! Dedicated Direct S3 local durable owner / catalog SQLite CAS engine.
//!
//! Inherited from internal draft `ba36e7e` (`cs_s3_catalog_v1`, `cs_s3_pending_v1`,
//! `cs_s3_receipt_v1`) and extended to production schema v2 with:
//! - Immutable generation history (`cs_s3_history_v1`) for consistent old/new readback
//! - Hash-chained append-only evidence index (`cs_s3_evidence_v1`)
//! - Explicit V1 -> V2 schema migration refusing foreign/WPS/ordinary Direct DBs
//! - Typed `CatalogHold` taxonomy (`unknown`, `partial`, `late drift`, CAS/owner/policy mismatch)
//! - Single-transaction CAS for fresh (gen 0 -> 1) and generational updates (gen N -> N+1)
//! - R2-4 `RemoteHeadEvidence` verification bridge
//! - Cold read-only inspect & crash/disconnect reconciliation (`reconcile_readonly`)
//!
//! Strictly isolated from WPS databases and ordinary Direct `meta`/`direct_files` tables.

use crate::direct_s3_host_catalog_contract::{
    Catalog, CatalogCandidate, CatalogHold, FreshDraft, FreshSplit, HoldKind, HostSnapshot,
    ObservedSplitHead, RemoteHeadEvidence, UpdateDraft, UpdateSplit, is_valid_digest_hex,
};
use anyhow::{Context, Result};
use rusqlite::{
    Connection, DropBehavior, ErrorCode, OpenFlags, OptionalExtension, Transaction,
    TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub use crate::direct_s3_host_catalog_contract::{HoldDisposition, extract_hold};

const MAX_RECORD: usize = 16 * 1024 * 1024;
pub const SCHEMA_VERSION_V1: i64 = 1;
pub const SCHEMA_VERSION_V2: i64 = 2;

const META: &str = "CREATE TABLE cs_s3_catalog_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),owner_raw BLOB NOT NULL,owner_digest TEXT NOT NULL,catalog_raw BLOB NOT NULL,catalog_digest TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0))";
const PENDING: &str = "CREATE TABLE cs_s3_pending_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),operation TEXT NOT NULL,prior_digest TEXT NOT NULL,prior_generation INTEGER NOT NULL CHECK(prior_generation>=0),draft_raw BLOB NOT NULL,draft_digest TEXT NOT NULL)";
const RECEIPTS: &str = "CREATE TABLE cs_s3_receipt_v1(operation TEXT PRIMARY KEY,record_raw BLOB NOT NULL,record_digest TEXT NOT NULL) WITHOUT ROWID";
const HISTORY: &str = "CREATE TABLE cs_s3_history_v1(generation INTEGER PRIMARY KEY CHECK(generation>=0),owner_digest TEXT NOT NULL,catalog_raw BLOB NOT NULL,catalog_digest TEXT NOT NULL) WITHOUT ROWID";
const EVIDENCE: &str = "CREATE TABLE cs_s3_evidence_v1(seq INTEGER PRIMARY KEY,operation TEXT NOT NULL,kind TEXT NOT NULL,catalog_generation INTEGER NOT NULL CHECK(catalog_generation>=0),catalog_digest TEXT NOT NULL,record_raw BLOB NOT NULL,record_digest TEXT NOT NULL)";

const FRESH_INTENT_TAG: &str = "direct-s3-local-intent-v1";
const UPDATE_INTENT_TAG: &str = "direct-s3-local-update-intent-v1";
const GENESIS_PREV_EVIDENCE: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn hash(raw: &[u8]) -> String {
    blake3::hash(raw).to_hex().to_string()
}

fn hold_ensure(cond: bool, hold: CatalogHold) -> Result<()> {
    if !cond {
        return Err(hold.into_error());
    }
    Ok(())
}

fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(value)?;
    hold_ensure(
        !raw.is_empty() && raw.len() <= MAX_RECORD,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog value extent out of bounds",
        ),
    )?;
    Ok(raw)
}

fn checked_raw(raw: &[u8], seal: &str) -> Result<()> {
    hold_ensure(
        !raw.is_empty()
            && raw.len() <= MAX_RECORD
            && is_valid_digest_hex(seal)
            && hash(raw) == seal,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog raw/digest mismatch",
        ),
    )
}

/// Durable SQLite journal mode for the dedicated Direct S3 catalog store.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalMode {
    Wal,
    Delete,
}

impl JournalMode {
    fn pragma_str(self) -> &'static str {
        match self {
            Self::Wal => "WAL",
            Self::Delete => "DELETE",
        }
    }
}

/// Configuration for opening a dedicated Direct S3 catalog SQLite file on disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreConfig {
    pub journal_mode: JournalMode,
    pub busy_timeout_ms: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            journal_mode: JournalMode::Wal,
            busy_timeout_ms: 5_000,
        }
    }
}

fn verify_safe_regular_path(path: &Path, must_exist: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let pm = fs::symlink_metadata(parent).map_err(|e| {
                CatalogHold::reject(
                    HoldKind::NamespaceOrMigrationHold,
                    format!("catalog parent directory missing or unreadable: {e}"),
                )
                .into_error()
            })?;
            hold_ensure(
                pm.is_dir() && !pm.file_type().is_symlink(),
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    None,
                    "catalog parent directory is not a safe directory",
                ),
            )?;
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(windows)]
            let is_reparse = {
                use std::os::windows::fs::MetadataExt;
                (meta.file_attributes() & 0x400) != 0
            };
            #[cfg(not(windows))]
            let is_reparse = false;
            hold_ensure(
                meta.is_file() && !meta.file_type().is_symlink() && !is_reparse,
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    None,
                    "catalog database path must be an ordinary regular file",
                ),
            )?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !must_exist => Ok(()),
        Err(e) => Err(CatalogHold::reject(
            HoldKind::NamespaceOrMigrationHold,
            format!("catalog database path unavailable: {e}"),
        )
        .into_error()),
    }
}

/// Open (or create) a dedicated real-disk SQLite writer connection configured
/// for durable `FULL` synchronization and `WAL` or `DELETE` journaling.
pub fn open_writer(path: &Path, config: StoreConfig) -> Result<Connection> {
    verify_safe_regular_path(path, false)?;
    let flags =
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags).map_err(|e| {
        CatalogHold::reject(
            HoldKind::NamespaceOrMigrationHold,
            format!("failed to open dedicated catalog writer: {e}"),
        )
        .into_error()
    })?;
    configure_writer_connection(&db, config)?;
    Ok(db)
}

/// Open an existing dedicated real-disk SQLite writer connection without creating a new file.
pub fn open_existing_writer(path: &Path, config: StoreConfig) -> Result<Connection> {
    verify_safe_regular_path(path, true)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags).map_err(|e| {
        CatalogHold::reject(
            HoldKind::NamespaceOrMigrationHold,
            format!("failed to open existing dedicated catalog writer: {e}"),
        )
        .into_error()
    })?;
    configure_writer_connection(&db, config)?;
    Ok(db)
}

fn configure_writer_connection(db: &Connection, config: StoreConfig) -> Result<()> {
    db.busy_timeout(std::time::Duration::from_millis(config.busy_timeout_ms))
        .map_err(|e| {
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                format!("failed to set busy_timeout: {e}"),
            )
            .into_error()
        })?;
    db.pragma_update(None, "foreign_keys", "ON")?;
    db.pragma_update(None, "trusted_schema", "OFF")?;
    db.pragma_update(None, "journal_mode", config.journal_mode.pragma_str())?;
    db.pragma_update(None, "synchronous", "FULL")?;
    writable(db)?;
    Ok(())
}

/// Open an existing dedicated real-disk SQLite connection in strict read-only mode
/// (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`). Zero bytes are written to disk.
pub fn open_readonly(path: &Path) -> Result<Connection> {
    verify_safe_regular_path(path, true)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags).map_err(|e| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("failed to open dedicated catalog read-only: {e}"),
        )
        .into_error()
    })?;
    db.busy_timeout(std::time::Duration::from_millis(5_000))?;
    db.pragma_update(None, "query_only", "ON")?;
    db.pragma_update(None, "trusted_schema", "OFF")?;
    let qo: i64 = db.query_row("PRAGMA query_only", [], |r| r.get(0))?;
    hold_ensure(
        qo == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "read-only connection failed to enforce query_only=ON",
        ),
    )?;
    Ok(db)
}

/// Open a dedicated SQLite connection for crash/restart read-only reconciliation.
/// Tries strict `SQLITE_OPEN_READ_ONLY` first; if an uncheckpointed crashed `-wal`
/// exists without a `-shm` index file, falls back to `PRAGMA query_only = ON` so
/// SQLite can read the committed WAL frames while forbidding all SQL mutations.
pub fn open_reconcile_readonly(path: &Path) -> Result<Connection> {
    if let Ok(db) = open_readonly(path) {
        if db
            .query_row("SELECT count(*) FROM main.sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .is_ok()
        {
            return Ok(db);
        }
    }
    verify_safe_regular_path(path, true)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(path, flags).map_err(|e| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("failed to open crashed WAL for read-only reconcile: {e}"),
        )
        .into_error()
    })?;
    db.busy_timeout(std::time::Duration::from_millis(5_000))?;
    db.pragma_update(None, "query_only", "ON")?;
    db.pragma_update(None, "trusted_schema", "OFF")?;
    let qo: i64 = db.query_row("PRAGMA query_only", [], |r| r.get(0))?;
    hold_ensure(
        qo == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "reconcile connection failed to enforce query_only=ON",
        ),
    )?;
    Ok(db)
}

/// Checkpoint and truncate WAL frames cleanly before shutdown.
pub fn checkpoint_wal(db: &mut Connection) -> Result<(i32, i32, i32)> {
    writable(db)?;
    let res: (i32, i32, i32) = db.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(res)
}

fn no_attach_or_temp_objects(db: &Connection) -> Result<()> {
    let mut s = db.prepare_cached("PRAGMA database_list")?;
    let rows = s
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    hold_ensure(
        rows.iter().any(|n| n == "main") && rows.iter().all(|n| n == "main" || n == "temp"),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog connection has attached database",
        ),
    )?;
    let temp: i64 = db
        .prepare_cached("SELECT count(*) FROM sqlite_temp_master")?
        .query_row([], |r| r.get(0))?;
    hold_ensure(
        temp == 0,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog connection has TEMP objects",
        ),
    )?;
    let writable_schema: i64 = db.query_row("PRAGMA writable_schema", [], |r| r.get(0))?;
    hold_ensure(
        writable_schema == 0,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog writable_schema enabled",
        ),
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchemaKind {
    Empty,
    V1,
    V2,
}

fn verify_schema(db: &Connection, expected_kind: SchemaKind) -> Result<()> {
    no_attach_or_temp_objects(db)?;
    let count: i64 = db
        .prepare_cached("SELECT count(*) FROM main.sqlite_master")?
        .query_row([], |r| r.get(0))?;
    let user_version: i64 = db.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
    let expected: &[(&str, &str)] = match expected_kind {
        SchemaKind::Empty => {
            hold_ensure(
                count == 0 && user_version == 0,
                CatalogHold::reject(
                    HoldKind::NamespaceOrMigrationHold,
                    "refuse initialization of nonempty or foreign database",
                ),
            )?;
            return Ok(());
        }
        SchemaKind::V1 => {
            hold_ensure(
                count == 3 && (user_version == 0 || user_version == SCHEMA_VERSION_V1),
                CatalogHold::hold_no_replay(
                    HoldKind::NamespaceOrMigrationHold,
                    None,
                    "database is not a qualified Direct S3 catalog v1 schema",
                ),
            )?;
            &[
                ("cs_s3_catalog_v1", META),
                ("cs_s3_pending_v1", PENDING),
                ("cs_s3_receipt_v1", RECEIPTS),
            ]
        }
        SchemaKind::V2 => {
            hold_ensure(
                count == 5 && user_version == SCHEMA_VERSION_V2,
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    None,
                    format!(
                        "dedicated catalog unexpected schema objects or user_version={user_version} (count={count})"
                    ),
                ),
            )?;
            &[
                ("cs_s3_catalog_v1", META),
                ("cs_s3_evidence_v1", EVIDENCE),
                ("cs_s3_history_v1", HISTORY),
                ("cs_s3_pending_v1", PENDING),
                ("cs_s3_receipt_v1", RECEIPTS),
            ]
        }
    };
    // Bound dynamic SQLite types and byte extents before allocating Rust Strings.
    let invalid: i64 = db
        .prepare_cached(
            "SELECT count(*) FROM main.sqlite_master WHERE
            typeof(type)!='text' OR length(CAST(type AS BLOB)) NOT BETWEEN 1 AND 16
            OR typeof(name)!='text' OR length(CAST(name AS BLOB)) NOT BETWEEN 1 AND 128
            OR typeof(tbl_name)!='text' OR length(CAST(tbl_name AS BLOB)) NOT BETWEEN 1 AND 128
            OR typeof(sql)!='text' OR length(CAST(sql AS BLOB)) NOT BETWEEN 1 AND 1024",
        )?
        .query_row([], |r| r.get(0))?;
    hold_ensure(
        invalid == 0,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog schema text extent/type",
        ),
    )?;
    let mut s = db.prepare_cached(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_master ORDER BY name LIMIT 6",
    )?;
    let rows = s
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    hold_ensure(
        rows.len() == expected.len(),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog unexpected schema objects",
        ),
    )?;
    for ((typ, name, table, sql), (want, ddl)) in rows.iter().zip(expected.iter()) {
        hold_ensure(
            typ == "table" && name == *want && table == *want && sql.as_deref() == Some(*ddl),
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                format!("dedicated catalog schema not qualified on {name}"),
            ),
        )?;
    }
    Ok(())
}

fn writable(db: &Connection) -> Result<()> {
    hold_ensure(
        db.is_autocommit(),
        CatalogHold::reject(
            HoldKind::StorageIntegrityDrift,
            "dedicated catalog outer transaction not permitted",
        ),
    )?;
    let query_only: i64 = db.query_row("PRAGMA query_only", [], |r| r.get(0))?;
    hold_ensure(
        query_only == 0,
        CatalogHold::reject(
            HoldKind::StorageIntegrityDrift,
            "dedicated catalog connection is query_only",
        ),
    )?;
    let sync: i64 = db.query_row("PRAGMA main.synchronous", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    hold_ensure(
        sync >= 2 && matches!(journal.as_str(), "delete" | "truncate" | "persist" | "wal"),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!(
                "dedicated catalog requires durable SQLite FULL journal (got sync={sync}, journal={journal})"
            ),
        ),
    )?;
    Ok(())
}

fn is_busy_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(f.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn write_tx<T>(
    db: &mut Connection,
    operation: Option<&str>,
    action: impl FnOnce(&Transaction<'_>) -> Result<T>,
) -> Result<T> {
    writable(db)?;
    let mut tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| {
            if is_busy_error(&e) {
                CatalogHold::reject(
                    HoldKind::ConcurrencyBusyHold,
                    format!("dedicated catalog writer busy/locked: {e}"),
                )
                .into_error()
            } else {
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    operation.map(str::to_owned),
                    format!("dedicated catalog failed to begin IMMEDIATE transaction: {e}"),
                )
                .into_error()
            }
        })?;
    match action(&tx) {
        Ok(value) => {
            tx.set_drop_behavior(DropBehavior::Ignore);
            if let Err(e) = tx.commit() {
                return Err(CatalogHold::hold_no_replay(
                    HoldKind::UnknownOutcomeHold,
                    operation.map(str::to_owned),
                    format!(
                        "dedicated catalog commit outcome uncertain: {e}; inspect, do not retry"
                    ),
                )
                .into_error());
            }
            Ok(value)
        }
        Err(error) => {
            tx.set_drop_behavior(DropBehavior::Ignore);
            match tx.rollback() {
                Ok(()) => Err(error),
                Err(rollback) => Err(CatalogHold::hold_no_replay(
                    HoldKind::UnknownOutcomeHold,
                    operation.map(str::to_owned),
                    format!(
                        "dedicated catalog rollback outcome uncertain ({rollback}) after {error:#}; discard connection, inspect, do not retry"
                    ),
                )
                .into_error()),
            }
        }
    }
}

fn read_tx<T>(db: &Connection, action: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
    hold_ensure(
        db.is_autocommit(),
        CatalogHold::reject(
            HoldKind::StorageIntegrityDrift,
            "dedicated catalog outer transaction not permitted",
        ),
    )?;
    let mut tx = db.unchecked_transaction().map_err(|e| {
        if is_busy_error(&e) {
            CatalogHold::reject(
                HoldKind::ConcurrencyBusyHold,
                format!("dedicated catalog reader busy/locked: {e}"),
            )
            .into_error()
        } else {
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                format!("dedicated catalog failed to begin read snapshot: {e}"),
            )
            .into_error()
        }
    })?;
    let result = action(&tx);
    tx.set_drop_behavior(DropBehavior::Ignore);
    if let Err(rollback) = tx.rollback() {
        return Err(CatalogHold::hold_no_replay(
            HoldKind::UnknownOutcomeHold,
            None,
            format!("dedicated catalog read snapshot close uncertain: {rollback}; discard connection"),
        )
        .into_error());
    }
    result
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CatalogValue {
    raw: Vec<u8>,
    seal: String,
    generation: i64,
}

fn catalog_value(host: &HostSnapshot, catalog: &Catalog) -> Result<CatalogValue> {
    let (raw, seal) = catalog.serialize_verified(host)?;
    hold_ensure(
        !raw.is_empty() && raw.len() <= MAX_RECORD && is_valid_digest_hex(&seal),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog value extent out of bounds",
        ),
    )?;
    let generation = i64::try_from(catalog.generation()).map_err(|_| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    Ok(CatalogValue {
        raw,
        seal,
        generation,
    })
}

fn owner_value(host: &HostSnapshot) -> Result<(Vec<u8>, String)> {
    host.validate()?;
    let raw = bytes(host)?;
    let seal = hash(&raw);
    Ok((raw, seal))
}

fn verify_stored_owner_matches(
    stored_raw: &[u8],
    stored_digest: &str,
    host: &HostSnapshot,
    expected_owner_raw: &[u8],
    expected_owner_digest: &str,
) -> Result<()> {
    if stored_raw == expected_owner_raw && stored_digest == expected_owner_digest {
        return Ok(());
    }
    checked_raw(stored_raw, stored_digest)?;
    let stored_owner: HostSnapshot = serde_json::from_slice(stored_raw).map_err(|e| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("stored owner JSON corrupted: {e}"),
        )
        .into_error()
    })?;
    hold_ensure(
        bytes(&stored_owner)? == stored_raw,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "stored owner JSON is non-canonical",
        ),
    )?;
    stored_owner.verify_matches(host)?;
    Err(CatalogHold::reject(
        HoldKind::OwnerBindingMismatch,
        "dedicated catalog stored owner raw/digest mismatch",
    )
    .into_error())
}

fn fetch_singleton_catalog_row(db: &Connection) -> Result<(Vec<u8>, String, Vec<u8>, String, i64)> {
    let (count, bounded): (i64, i64) = db
        .prepare_cached(
            "SELECT count(*), coalesce(sum(CASE WHEN slot=1
                AND typeof(owner_raw)='blob' AND length(owner_raw) BETWEEN 1 AND ?1
                AND typeof(catalog_raw)='blob' AND length(catalog_raw) BETWEEN 1 AND ?1
                AND typeof(owner_digest)='text' AND length(CAST(owner_digest AS BLOB))=64
                AND typeof(catalog_digest)='text' AND length(CAST(catalog_digest AS BLOB))=64
                AND typeof(generation)='integer' AND generation>=0
                THEN 1 ELSE 0 END), 0)
            FROM main.cs_s3_catalog_v1",
        )?
        .query_row([MAX_RECORD as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    hold_ensure(
        count == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog singleton missing",
        ),
    )?;
    hold_ensure(
        bounded == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "dedicated catalog stored extent/type",
        ),
    )?;
    let row: (Vec<u8>, String, Vec<u8>, String, i64) = db
        .prepare_cached(
            "SELECT owner_raw,owner_digest,catalog_raw,catalog_digest,generation FROM main.cs_s3_catalog_v1 WHERE slot=1",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    Ok(row)
}

#[allow(dead_code)]
fn stored_baseline(db: &Connection, host: &HostSnapshot) -> Result<CatalogValue> {
    let (owner_raw, owner_digest) = owner_value(host)?;
    let row = fetch_singleton_catalog_row(db)?;
    verify_stored_owner_matches(&row.0, &row.1, host, &owner_raw, &owner_digest)?;
    checked_raw(&row.2, &row.3)?;
    Ok(CatalogValue {
        raw: row.2,
        seal: row.3,
        generation: row.4,
    })
}

fn read_stored_baseline(db: &Connection, host: &HostSnapshot) -> Result<(Vec<u8>, String, Catalog, CatalogValue)> {
    let (owner_raw, owner_digest) = owner_value(host)?;
    let row = fetch_singleton_catalog_row(db)?;
    verify_stored_owner_matches(&row.0, &row.1, host, &owner_raw, &owner_digest)?;
    let catalog = Catalog::decode_verified(host, &row.2, &row.3)?;
    let expected_gen = i64::try_from(catalog.generation()).map_err(|_| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "stored catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    hold_ensure(
        row.4 == expected_gen,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "stored catalog generation column drifted from sealed catalog",
        ),
    )?;
    let val = CatalogValue {
        raw: row.2,
        seal: row.3,
        generation: row.4,
    };
    Ok((owner_raw, owner_digest, catalog, val))
}

fn exact_baseline(
    db: &Connection,
    host: &HostSnapshot,
    expected: &CatalogValue,
) -> Result<(Vec<u8>, String)> {
    let (owner_raw, owner_digest) = owner_value(host)?;
    let row = fetch_singleton_catalog_row(db)?;
    verify_stored_owner_matches(&row.0, &row.1, host, &owner_raw, &owner_digest)?;
    // Fast path: `expected` is already validated and sealed in memory; exact byte-for-byte
    // equality proves stored baseline integrity without re-parsing/re-serializing the catalog JSON.
    if row.2 == expected.raw && row.3 == expected.seal && row.4 == expected.generation {
        return Ok((owner_raw, owner_digest));
    }
    // Slow path on mismatch: still verify storage integrity before classifying CAS conflict.
    let catalog = Catalog::decode_verified(host, &row.2, &row.3)?;
    let expected_gen = i64::try_from(catalog.generation()).map_err(|_| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "stored catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    hold_ensure(
        row.4 == expected_gen,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "stored catalog generation column drifted from sealed catalog",
        ),
    )?;
    Err(CatalogHold::reject(
        HoldKind::CatalogCasConflict,
        "dedicated catalog prior generation or digest changed",
    )
    .into_error())
}

/// Persisted pending intent record (exact fields inherited from `ba36e7e`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub operation: String,
    pub prior_digest: String,
    pub prior_generation: i64,
    pub draft_raw: Vec<u8>,
    pub draft_digest: String,
}

fn draft_review_fresh(
    host: &HostSnapshot,
    prior: &CatalogValue,
    selected: &FreshSplit,
    operation: &str,
) -> Result<Review> {
    hold_ensure(
        is_valid_digest_hex(operation),
        CatalogHold::reject(
            HoldKind::PendingConflictNoReplay,
            "invalid explicit operation identity",
        ),
    )?;
    let raw = bytes(&(
        FRESH_INTENT_TAG,
        operation,
        host,
        &prior.seal,
        prior.generation,
        selected,
    ))?;
    Ok(Review {
        operation: operation.to_owned(),
        prior_digest: prior.seal.clone(),
        prior_generation: prior.generation,
        draft_digest: hash(&raw),
        draft_raw: raw,
    })
}

fn draft_review_update(
    host: &HostSnapshot,
    prior: &CatalogValue,
    selected: &UpdateSplit,
    operation: &str,
) -> Result<Review> {
    hold_ensure(
        is_valid_digest_hex(operation),
        CatalogHold::reject(
            HoldKind::PendingConflictNoReplay,
            "invalid explicit operation identity",
        ),
    )?;
    let raw = bytes(&(
        UPDATE_INTENT_TAG,
        operation,
        host,
        &prior.seal,
        prior.generation,
        selected,
    ))?;
    Ok(Review {
        operation: operation.to_owned(),
        prior_digest: prior.seal.clone(),
        prior_generation: prior.generation,
        draft_digest: hash(&raw),
        draft_raw: raw,
    })
}

fn decode_pending_candidate(
    review: &Review,
    current: &HostSnapshot,
    prior: &CatalogValue,
) -> Result<CatalogCandidate> {
    checked_raw(&review.draft_raw, &review.draft_digest)?;
    hold_ensure(
        is_valid_digest_hex(&review.operation)
            && is_valid_digest_hex(&review.prior_digest)
            && review.prior_generation >= 0,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(review.operation.clone()),
            "invalid pending review identity",
        ),
    )?;
    if let Ok((tag, op, host, seal, gen, selected)) =
        serde_json::from_slice::<(String, String, HostSnapshot, String, i64, FreshSplit)>(
            &review.draft_raw,
        )
    {
        if tag == FRESH_INTENT_TAG {
            host.verify_matches(current)?;
            hold_ensure(
                op == review.operation
                    && seal == prior.seal
                    && gen == prior.generation
                    && seal == review.prior_digest
                    && gen == review.prior_generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PendingConflictNoReplay,
                    Some(review.operation.clone()),
                    "pending fresh draft does not match current baseline/operation",
                ),
            )?;
            let recomputed = draft_review_fresh(current, prior, &selected, &op)?;
            hold_ensure(
                recomputed == *review,
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    Some(review.operation.clone()),
                    "pending fresh draft canonical bytes drifted",
                ),
            )?;
            return Ok(CatalogCandidate::Fresh(selected));
        }
    }
    if let Ok((tag, op, host, seal, gen, selected)) =
        serde_json::from_slice::<(String, String, HostSnapshot, String, i64, UpdateSplit)>(
            &review.draft_raw,
        )
    {
        if tag == UPDATE_INTENT_TAG {
            host.verify_matches(current)?;
            hold_ensure(
                op == review.operation
                    && seal == prior.seal
                    && gen == prior.generation
                    && seal == review.prior_digest
                    && gen == review.prior_generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PendingConflictNoReplay,
                    Some(review.operation.clone()),
                    "pending update draft does not match current baseline/operation",
                ),
            )?;
            let recomputed = draft_review_update(current, prior, &selected, &op)?;
            hold_ensure(
                recomputed == *review,
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    Some(review.operation.clone()),
                    "pending update draft canonical bytes drifted",
                ),
            )?;
            return Ok(CatalogCandidate::Update(selected));
        }
    }
    Err(CatalogHold::hold_no_replay(
        HoldKind::StorageIntegrityDrift,
        Some(review.operation.clone()),
        "unrecognized or corrupted pending draft payload",
    )
    .into_error())
}

fn pending(db: &Connection) -> Result<Option<Review>> {
    let (count, bounded): (i64, i64) = db
        .prepare_cached(
            "SELECT count(*), coalesce(sum(CASE WHEN slot=1
                AND typeof(operation)='text' AND length(CAST(operation AS BLOB))=64
                AND typeof(prior_digest)='text' AND length(CAST(prior_digest AS BLOB))=64
                AND typeof(draft_digest)='text' AND length(CAST(draft_digest AS BLOB))=64
                AND typeof(prior_generation)='integer' AND prior_generation>=0
                AND typeof(draft_raw)='blob' AND length(draft_raw) BETWEEN 1 AND ?1
                THEN 1 ELSE 0 END), 0)
            FROM main.cs_s3_pending_v1",
        )?
        .query_row([MAX_RECORD as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    hold_ensure(
        (count == 0 || count == 1) && bounded == count,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "pending stored extent/type",
        ),
    )?;
    if count == 0 {
        return Ok(None);
    }
    let value: Option<Review> = db
        .prepare_cached(
            "SELECT operation,prior_digest,prior_generation,draft_raw,draft_digest FROM main.cs_s3_pending_v1 WHERE slot=1",
        )?
        .query_row([], |r| {
            Ok(Review {
                operation: r.get(0)?,
                prior_digest: r.get(1)?,
                prior_generation: r.get(2)?,
                draft_raw: r.get(3)?,
                draft_digest: r.get(4)?,
            })
        })
        .optional()?;
    hold_ensure(
        value.is_some(),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "unexpected pending table row count",
        ),
    )?;
    if let Some(v) = &value {
        hold_ensure(
            is_valid_digest_hex(&v.operation)
                && is_valid_digest_hex(&v.prior_digest)
                && v.prior_generation >= 0,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(v.operation.clone()),
                "invalid pending identity",
            ),
        )?;
        checked_raw(&v.draft_raw, &v.draft_digest)?;
    }
    Ok(value)
}

/// Durable commit receipt stored atomically with the catalog CAS update
/// (exact fields inherited from `ba36e7e`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub operation: String,
    pub owner_digest: String,
    pub draft_digest: String,
    pub prior_catalog_digest: String,
    pub prior_generation: i64,
    pub next_catalog_digest: String,
    pub next_generation: i64,
    pub observed_digest: String,
}

fn read_receipt(db: &Connection, operation: &str) -> Result<Option<Receipt>> {
    hold_ensure(
        is_valid_digest_hex(operation),
        CatalogHold::reject(
            HoldKind::PendingConflictNoReplay,
            "invalid receipt operation digest",
        ),
    )?;
    let (count, bounded): (i64, i64) = db
        .prepare_cached(
            "SELECT count(*), coalesce(sum(CASE WHEN
                typeof(operation)='text' AND length(CAST(operation AS BLOB))=64
                AND typeof(record_digest)='text' AND length(CAST(record_digest AS BLOB))=64
                AND typeof(record_raw)='blob' AND length(record_raw) BETWEEN 1 AND ?2
                THEN 1 ELSE 0 END), 0)
            FROM main.cs_s3_receipt_v1 WHERE operation=?1",
        )?
        .query_row(params![operation, MAX_RECORD as i64], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    if count == 0 {
        return Ok(None);
    }
    hold_ensure(
        count == 1 && bounded == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(operation.to_owned()),
            "receipt stored extent/type",
        ),
    )?;
    let stored: Option<(Vec<u8>, String)> = db
        .prepare_cached(
            "SELECT record_raw,record_digest FROM main.cs_s3_receipt_v1 WHERE operation=?1",
        )?
        .query_row([operation], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((raw, seal)) = stored else {
        return Ok(None);
    };
    checked_raw(&raw, &seal)?;
    let receipt: Receipt = serde_json::from_slice(&raw).map_err(|e| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(operation.to_owned()),
            format!("stored receipt JSON corrupted: {e}"),
        )
        .into_error()
    })?;
    hold_ensure(
        receipt.operation == operation
            && bytes(&receipt)? == raw
            && [
                &receipt.owner_digest,
                &receipt.draft_digest,
                &receipt.prior_catalog_digest,
                &receipt.next_catalog_digest,
                &receipt.observed_digest,
            ]
            .iter()
            .all(|s| is_valid_digest_hex(s))
            && receipt.prior_generation >= 0
            && receipt.prior_generation.checked_add(1) == Some(receipt.next_generation),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(operation.to_owned()),
            "invalid or tampered exact receipt",
        ),
    )?;
    Ok(Some(receipt))
}

/// Kind of event recorded in the hash-chained SQLite evidence index (`cs_s3_evidence_v1`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Initialized,
    MigratedV1ToV2,
    IntentRecorded,
    CasCommitted,
    HoldRecorded,
}

impl EvidenceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "initialized",
            Self::MigratedV1ToV2 => "migrated_v1_to_v2",
            Self::IntentRecorded => "intent_recorded",
            Self::CasCommitted => "cas_committed",
            Self::HoldRecorded => "hold_recorded",
        }
    }
}

/// Tamper-evident, hash-chained audit record stored in `cs_s3_evidence_v1`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub seq: i64,
    pub operation: String,
    pub kind: EvidenceKind,
    pub owner_digest: String,
    pub catalog_generation: i64,
    pub catalog_digest: String,
    pub prev_evidence_digest: String,
    pub detail_digest: String,
    pub summary: String,
}

fn append_evidence(
    tx: &Transaction<'_>,
    operation: &str,
    kind: EvidenceKind,
    owner_digest: &str,
    catalog_generation: i64,
    catalog_digest: &str,
    detail_digest: &str,
    summary: impl Into<String>,
) -> Result<(EvidenceRecord, String)> {
    hold_ensure(
        is_valid_digest_hex(operation)
            && is_valid_digest_hex(owner_digest)
            && is_valid_digest_hex(catalog_digest)
            && is_valid_digest_hex(detail_digest)
            && catalog_generation >= 0,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(operation.to_owned()),
            "invalid evidence index field",
        ),
    )?;
    let last: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, record_digest FROM main.cs_s3_evidence_v1 ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (next_seq, prev_digest) = match last {
        None => (1i64, GENESIS_PREV_EVIDENCE.to_owned()),
        Some((seq, digest)) => {
            hold_ensure(
                seq >= 1 && is_valid_digest_hex(&digest),
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    None,
                    "corrupted previous evidence sequence",
                ),
            )?;
            let next_seq = seq.checked_add(1).context("evidence seq overflow")?;
            (next_seq, digest)
        }
    };
    let record = EvidenceRecord {
        seq: next_seq,
        operation: operation.to_owned(),
        kind,
        owner_digest: owner_digest.to_owned(),
        catalog_generation,
        catalog_digest: catalog_digest.to_owned(),
        prev_evidence_digest: prev_digest,
        detail_digest: detail_digest.to_owned(),
        summary: summary.into(),
    };
    let raw = bytes(&record)?;
    let seal = hash(&raw);
    hold_ensure(
        tx.execute(
            "INSERT INTO main.cs_s3_evidence_v1 VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                record.seq,
                &record.operation,
                record.kind.as_str(),
                record.catalog_generation,
                &record.catalog_digest,
                &raw,
                &seal
            ],
        )? == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(operation.to_owned()),
            "evidence insert failed",
        ),
    )?;
    Ok((record, seal))
}

fn verify_evidence_row(
    seq: i64,
    op: &str,
    kind_str: &str,
    cat_gen: i64,
    cat_digest: &str,
    len: i64,
    raw: &[u8],
    seal: &str,
    expected_owner_digest: &str,
    expected_prev: &str,
) -> Result<EvidenceRecord> {
    hold_ensure(
        len > 0 && len <= MAX_RECORD as i64,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("evidence extent mismatch at seq={seq}"),
        ),
    )?;
    checked_raw(raw, seal)?;
    let rec: EvidenceRecord = serde_json::from_slice(raw).map_err(|e| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("evidence record JSON corrupted at seq={seq}: {e}"),
        )
        .into_error()
    })?;
    hold_ensure(
        bytes(&rec)? == raw
            && rec.seq == seq
            && rec.operation == op
            && rec.kind.as_str() == kind_str
            && rec.catalog_generation == cat_gen
            && rec.catalog_digest == cat_digest
            && rec.owner_digest == expected_owner_digest
            && rec.prev_evidence_digest == expected_prev
            && is_valid_digest_hex(&rec.detail_digest),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(op.to_owned()),
            format!("evidence hash chain or column integrity drifted at seq={seq}"),
        ),
    )?;
    Ok(rec)
}

/// O(1) tip integrity check for hot-path writes and point lookups: verifies
/// contiguous count (`count(*) == max(seq)`), tip seal/canonical JSON/owner,
/// and exact hash-chain linkage to `seq - 1` (or genesis when `seq == 1`).
/// Full-chain audit remains enforced in `verify_evidence_chain` (used by
/// `initialize`, `migrate_v1_to_v2`, `inspect_evidence_index`, `reconcile_readonly`).
fn verify_evidence_tip(db: &Connection, expected_owner_digest: &str) -> Result<()> {
    let (count, max_seq): (i64, Option<i64>) = db
        .prepare_cached("SELECT count(*), max(seq) FROM main.cs_s3_evidence_v1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let Some(tip_seq) = max_seq else {
        return Err(CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "evidence index unexpectedly empty",
        )
        .into_error());
    };
    hold_ensure(
        count >= 1 && tip_seq == count,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            format!("evidence sequence count mismatch (count={count}, max_seq={tip_seq})"),
        ),
    )?;
    let (seq, op, kind_str, cat_gen, cat_digest, len, raw, seal): (
        i64,
        String,
        String,
        i64,
        String,
        i64,
        Vec<u8>,
        String,
    ) = db
        .prepare_cached(
            "SELECT seq,operation,kind,catalog_generation,catalog_digest,length(record_raw),record_raw,record_digest FROM main.cs_s3_evidence_v1 WHERE seq=?1",
        )?
        .query_row([tip_seq], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?;
    let expected_prev = if tip_seq == 1 {
        GENESIS_PREV_EVIDENCE.to_owned()
    } else {
        db.prepare_cached("SELECT record_digest FROM main.cs_s3_evidence_v1 WHERE seq=?1")?
            .query_row([tip_seq - 1], |r| r.get::<_, String>(0))
            .map_err(|_| {
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    None,
                    format!("missing predecessor evidence row at seq={}", tip_seq - 1),
                )
                .into_error()
            })?
    };
    let _ = verify_evidence_row(
        seq,
        &op,
        &kind_str,
        cat_gen,
        &cat_digest,
        len,
        &raw,
        &seal,
        expected_owner_digest,
        &expected_prev,
    )?;
    Ok(())
}

fn verify_evidence_chain(db: &Connection, expected_owner_digest: &str) -> Result<Vec<EvidenceRecord>> {
    let mut stmt = db.prepare_cached(
        "SELECT seq,operation,kind,catalog_generation,catalog_digest,length(record_raw),record_raw,record_digest FROM main.cs_s3_evidence_v1 ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut expected_seq = 1i64;
    let mut expected_prev = GENESIS_PREV_EVIDENCE.to_owned();
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let op: String = r.get(1)?;
        let kind_str: String = r.get(2)?;
        let cat_gen: i64 = r.get(3)?;
        let cat_digest: String = r.get(4)?;
        let len: i64 = r.get(5)?;
        let raw: Vec<u8> = r.get(6)?;
        let seal: String = r.get(7)?;
        hold_ensure(
            seq == expected_seq,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                format!("evidence sequence gap at seq={seq} (expected {expected_seq})"),
            ),
        )?;
        let rec = verify_evidence_row(
            seq,
            &op,
            &kind_str,
            cat_gen,
            &cat_digest,
            len,
            &raw,
            &seal,
            expected_owner_digest,
            &expected_prev,
        )?;
        expected_prev = seal;
        expected_seq = expected_seq
            .checked_add(1)
            .context("evidence seq overflow")?;
        out.push(rec);
    }
    hold_ensure(
        !out.is_empty(),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "evidence index unexpectedly empty",
        ),
    )?;
    Ok(out)
}

fn insert_history_snapshot(
    tx: &Transaction<'_>,
    owner_digest: &str,
    val: &CatalogValue,
) -> Result<()> {
    hold_ensure(
        tx.execute(
            "INSERT INTO main.cs_s3_history_v1 VALUES(?1,?2,?3,?4)",
            params![val.generation, owner_digest, &val.raw, &val.seal],
        )? == 1,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "history snapshot insert failed",
        ),
    )?;
    Ok(())
}

fn verify_history_snapshot_exact(
    db: &Connection,
    expected_owner_digest: &str,
    expected: &CatalogValue,
) -> Result<bool> {
    let row: Option<(String, Vec<u8>, String)> = db
        .prepare_cached(
            "SELECT owner_digest,catalog_raw,catalog_digest FROM main.cs_s3_history_v1 WHERE generation=?1",
        )?
        .query_row([expected.generation], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    Ok(matches!(
        row,
        Some((owner_d, raw, seal))
            if owner_d == expected_owner_digest && raw == expected.raw && seal == expected.seal
    ))
}

fn read_history_snapshot(
    db: &Connection,
    host: &HostSnapshot,
    expected_owner_digest: &str,
    generation: i64,
) -> Result<Option<(Catalog, CatalogValue)>> {
    let extent: Option<i64> = db
        .query_row(
            "SELECT length(catalog_raw) FROM main.cs_s3_history_v1 WHERE generation=?1",
            [generation],
            |r| r.get(0),
        )
        .optional()?;
    hold_ensure(
        extent.map_or(true, |n| n > 0 && n <= MAX_RECORD as i64),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "history snapshot stored extent out of bounds",
        ),
    )?;
    let row: Option<(String, Vec<u8>, String)> = db
        .query_row(
            "SELECT owner_digest,catalog_raw,catalog_digest FROM main.cs_s3_history_v1 WHERE generation=?1",
            [generation],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stored_owner_digest, raw, seal)) = row else {
        return Ok(None);
    };
    hold_ensure(
        stored_owner_digest == expected_owner_digest,
        CatalogHold::hold_no_replay(
            HoldKind::OwnerBindingMismatch,
            None,
            "history snapshot owner digest mismatch",
        ),
    )?;
    checked_raw(&raw, &seal)?;
    let catalog = Catalog::decode_verified(host, &raw, &seal)?;
    hold_ensure(
        i64::try_from(catalog.generation()).ok() == Some(generation),
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            None,
            "history snapshot generation mismatch",
        ),
    )?;
    Ok(Some((
        catalog,
        CatalogValue {
            raw,
            seal,
            generation,
        },
    )))
}

/// Initialize a brand-new empty SQLite database with the dedicated Direct S3
/// catalog schema v2 (`cs_s3_catalog_v1`, `cs_s3_pending_v1`, `cs_s3_receipt_v1`,
/// `cs_s3_history_v1`, `cs_s3_evidence_v1`). Refuses non-empty / foreign databases.
pub fn initialize(db: &mut Connection, host: &HostSnapshot) -> Result<Catalog> {
    let catalog = Catalog::empty_draft(host)?;
    let value = catalog_value(host, &catalog)?;
    let (owner_raw, owner_digest) = owner_value(host)?;
    let init_op = hash(&bytes(&("direct-s3-init-v2", &owner_digest, &value.seal))?);
    write_tx(db, Some(&init_op), |tx| {
        verify_schema(tx, SchemaKind::Empty)?;
        for ddl in [META, PENDING, RECEIPTS, HISTORY, EVIDENCE] {
            tx.execute_batch(ddl)?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION_V2)?;
        hold_ensure(
            tx.execute(
                "INSERT INTO main.cs_s3_catalog_v1 VALUES(1,?1,?2,?3,?4,?5)",
                params![
                    &owner_raw,
                    &owner_digest,
                    &value.raw,
                    &value.seal,
                    value.generation
                ],
            )? == 1,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(init_op.clone()),
                "catalog init row insert failed",
            ),
        )?;
        insert_history_snapshot(tx, &owner_digest, &value)?;
        append_evidence(
            tx,
            &init_op,
            EvidenceKind::Initialized,
            &owner_digest,
            value.generation,
            &value.seal,
            &owner_digest,
            "initialized dedicated Direct S3 catalog v2",
        )?;
        verify_schema(tx, SchemaKind::V2)?;
        exact_baseline(tx, host, &value)?;
        verify_evidence_chain(tx, &owner_digest)?;
        Ok(())
    })?;
    Ok(catalog)
}

/// Initialize a legacy `ba36e7e` 3-table schema v1 database (used to test and
/// verify safe V1 -> V2 production migration).
pub fn initialize_v1_compat(db: &mut Connection, host: &HostSnapshot) -> Result<Catalog> {
    let catalog = Catalog::empty_draft(host)?;
    let value = catalog_value(host, &catalog)?;
    let (owner_raw, owner_digest) = owner_value(host)?;
    write_tx(db, None, |tx| {
        verify_schema(tx, SchemaKind::Empty)?;
        for ddl in [META, PENDING, RECEIPTS] {
            tx.execute_batch(ddl)?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION_V1)?;
        hold_ensure(
            tx.execute(
                "INSERT INTO main.cs_s3_catalog_v1 VALUES(1,?1,?2,?3,?4,?5)",
                params![
                    &owner_raw,
                    &owner_digest,
                    &value.raw,
                    &value.seal,
                    value.generation
                ],
            )? == 1,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                "catalog v1 init row insert failed",
            ),
        )?;
        verify_schema(tx, SchemaKind::V1)?;
        exact_baseline(tx, host, &value)?;
        Ok(())
    })?;
    Ok(catalog)
}

/// Explicitly migrate a qualified `ba36e7e` Direct S3 v1 database to production
/// schema v2 in a single atomic transaction, preserving catalog, pending intent,
/// and receipts verbatim while refusing any foreign/WPS/unknown database.
pub fn migrate_v1_to_v2(db: &mut Connection, host: &HostSnapshot) -> Result<Catalog> {
    let (_, expected_owner_digest) = owner_value(host)?;
    let mig_op = hash(&bytes(&("direct-s3-migrate-v1-to-v2", &expected_owner_digest))?);
    write_tx(db, Some(&mig_op), |tx| {
        verify_schema(tx, SchemaKind::V1)?;
        let (_, owner_digest, catalog, baseline) = read_stored_baseline(tx, host)?;
        let existing_pending = pending(tx)?;
        if let Some(p) = &existing_pending {
            hold_ensure(
                p.prior_digest == baseline.seal && p.prior_generation == baseline.generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(p.operation.clone()),
                    "cannot migrate v1 catalog with mismatched pending predecessor",
                ),
            )?;
        }
        for ddl in [HISTORY, EVIDENCE] {
            tx.execute_batch(ddl)?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION_V2)?;
        insert_history_snapshot(tx, &owner_digest, &baseline)?;
        append_evidence(
            tx,
            &mig_op,
            EvidenceKind::MigratedV1ToV2,
            &owner_digest,
            baseline.generation,
            &baseline.seal,
            &baseline.seal,
            format!("migrated Direct S3 catalog v1 -> v2 at generation {}", baseline.generation),
        )?;
        verify_schema(tx, SchemaKind::V2)?;
        exact_baseline(tx, host, &baseline)?;
        hold_ensure(
            pending(tx)? == existing_pending,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(mig_op.clone()),
                "pending intent altered during v1 -> v2 migration",
            ),
        )?;
        verify_evidence_chain(tx, &owner_digest)?;
        Ok(catalog)
    })
}

/// Record an explicit local fresh generation-1 intent before remote publication.
/// Caller must prove remote head absence and authorization before invoking.
pub fn begin(
    db: &mut Connection,
    expected: &HostSnapshot,
    current: &HostSnapshot,
    catalog: &Catalog,
    expected_digest: &str,
    selected: &FreshSplit,
    prior_head: Option<&ObservedSplitHead>,
    operation: &str,
) -> Result<Review> {
    let value = catalog_value(current, catalog)?;
    FreshDraft::plan_with_verified_prior(
        expected,
        current,
        catalog,
        &value.seal,
        expected_digest,
        selected.clone(),
        prior_head,
    )?;
    let review = draft_review_fresh(current, &value, selected, operation)?;
    write_tx(db, Some(operation), |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest) = exact_baseline(tx, current, &value)?;
        hold_ensure(
            pending(tx)?.is_none() && read_receipt(tx, operation)?.is_none(),
            CatalogHold::hold_no_replay(
                HoldKind::PendingConflictNoReplay,
                Some(operation.to_owned()),
                "pending or operation already exists; no replay",
            ),
        )?;
        hold_ensure(
            tx.execute(
                "INSERT INTO main.cs_s3_pending_v1 VALUES(1,?1,?2,?3,?4,?5)",
                params![
                    &review.operation,
                    &review.prior_digest,
                    review.prior_generation,
                    &review.draft_raw,
                    &review.draft_digest
                ],
            )? == 1,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(operation.to_owned()),
                "pending insert failed",
            ),
        )?;
        append_evidence(
            tx,
            operation,
            EvidenceKind::IntentRecorded,
            &owner_digest,
            value.generation,
            &value.seal,
            &review.draft_digest,
            format!("recorded fresh gen-1 intent for {}", selected.path),
        )?;
        hold_ensure(
            pending(tx)?.as_ref() == Some(&review),
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(operation.to_owned()),
                "pending readback mismatch",
            ),
        )?;
        Ok(())
    })?;
    Ok(review)
}

/// Record an explicit local generation N -> N+1 update intent binding exact prior
/// head/manifest/ETag seal and policy/recipe digest before remote conditional PUT.
pub fn begin_update(
    db: &mut Connection,
    expected: &HostSnapshot,
    current: &HostSnapshot,
    catalog: &Catalog,
    expected_digest: &str,
    selected: &UpdateSplit,
    observed_prior_head: &ObservedSplitHead,
    operation: &str,
) -> Result<Review> {
    let value = catalog_value(current, catalog)?;
    UpdateDraft::plan_with_verified_prior(
        expected,
        current,
        catalog,
        &value.seal,
        expected_digest,
        selected.clone(),
        observed_prior_head,
    )?;
    let review = draft_review_update(current, &value, selected, operation)?;
    write_tx(db, Some(operation), |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest) = exact_baseline(tx, current, &value)?;
        hold_ensure(
            pending(tx)?.is_none() && read_receipt(tx, operation)?.is_none(),
            CatalogHold::hold_no_replay(
                HoldKind::PendingConflictNoReplay,
                Some(operation.to_owned()),
                "pending or operation already exists; no replay",
            ),
        )?;
        hold_ensure(
            tx.execute(
                "INSERT INTO main.cs_s3_pending_v1 VALUES(1,?1,?2,?3,?4,?5)",
                params![
                    &review.operation,
                    &review.prior_digest,
                    review.prior_generation,
                    &review.draft_raw,
                    &review.draft_digest
                ],
            )? == 1,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(operation.to_owned()),
                "pending update insert failed",
            ),
        )?;
        append_evidence(
            tx,
            operation,
            EvidenceKind::IntentRecorded,
            &owner_digest,
            value.generation,
            &value.seal,
            &review.draft_digest,
            format!(
                "recorded update intent gen {} -> {} for {}",
                selected.prior_head.generation,
                selected.next_generation()?,
                selected.path
            ),
        )?;
        hold_ensure(
            pending(tx)?.as_ref() == Some(&review),
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(operation.to_owned()),
                "pending update readback mismatch",
            ),
        )?;
        Ok(())
    })?;
    Ok(review)
}

fn commit_delta_single_tx(
    db: &mut Connection,
    current: &HostSnapshot,
    prior: &CatalogValue,
    next: &CatalogValue,
    reviewed: &Review,
    observed: &ObservedSplitHead,
    summary: String,
    before_commit: impl FnOnce() -> Result<()>,
    after_commit: impl FnOnce() -> Result<()>,
) -> Result<Receipt> {
    let observed_digest = hash(&bytes(observed)?);
    let receipt = write_tx(db, Some(&reviewed.operation), |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (owner_raw, owner_digest) = exact_baseline(tx, current, prior)?;
        hold_ensure(
            pending(tx)?.as_ref() == Some(reviewed)
                && read_receipt(tx, &reviewed.operation)?.is_none(),
            CatalogHold::hold_no_replay(
                HoldKind::PendingConflictNoReplay,
                Some(reviewed.operation.clone()),
                "pending exact CAS or receipt mismatch; no replay",
            ),
        )?;
        let receipt = Receipt {
            operation: reviewed.operation.clone(),
            owner_digest: owner_digest.clone(),
            draft_digest: reviewed.draft_digest.clone(),
            prior_catalog_digest: prior.seal.clone(),
            prior_generation: prior.generation,
            next_catalog_digest: next.seal.clone(),
            next_generation: next.generation,
            observed_digest: observed_digest.clone(),
        };
        let raw_receipt = bytes(&receipt)?;
        let seal_receipt = hash(&raw_receipt);
        hold_ensure(
            tx.execute(
                "UPDATE main.cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=?3
                WHERE slot=1 AND owner_raw=?4 AND owner_digest=?5 AND catalog_raw=?6 AND catalog_digest=?7 AND generation=?8",
                params![
                    &next.raw,
                    &next.seal,
                    next.generation,
                    &owner_raw,
                    &owner_digest,
                    &prior.raw,
                    &prior.seal,
                    prior.generation
                ],
            )? == 1,
            CatalogHold::reject_op(
                HoldKind::CatalogCasConflict,
                &reviewed.operation,
                "catalog compare-and-set failed",
            ),
        )?;
        insert_history_snapshot(tx, &owner_digest, next)?;
        hold_ensure(
            tx.execute(
                "INSERT INTO main.cs_s3_receipt_v1 VALUES(?1,?2,?3)",
                params![&reviewed.operation, &raw_receipt, &seal_receipt],
            )? == 1,
            CatalogHold::hold_no_replay(
                HoldKind::PendingConflictNoReplay,
                Some(reviewed.operation.clone()),
                "receipt insert failed",
            ),
        )?;
        hold_ensure(
            tx.execute(
                "DELETE FROM main.cs_s3_pending_v1 WHERE slot=1 AND operation=?1 AND prior_digest=?2
                AND prior_generation=?3 AND draft_raw=?4 AND draft_digest=?5",
                params![
                    &reviewed.operation,
                    &reviewed.prior_digest,
                    reviewed.prior_generation,
                    &reviewed.draft_raw,
                    &reviewed.draft_digest
                ],
            )? == 1,
            CatalogHold::reject_op(
                HoldKind::PendingConflictNoReplay,
                &reviewed.operation,
                "pending compare-and-clear failed",
            ),
        )?;
        append_evidence(
            tx,
            &reviewed.operation,
            EvidenceKind::CasCommitted,
            &owner_digest,
            next.generation,
            &next.seal,
            &seal_receipt,
            summary,
        )?;
        exact_baseline(tx, current, next)?;
        let hist_ok = verify_history_snapshot_exact(tx, &owner_digest, next)?;
        hold_ensure(
            hist_ok
                && pending(tx)?.is_none()
                && read_receipt(tx, &reviewed.operation)?.as_ref() == Some(&receipt),
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                Some(reviewed.operation.clone()),
                "settlement readback mismatch",
            ),
        )?;
        verify_evidence_tip(tx, &owner_digest)?;
        before_commit()?;
        Ok(receipt)
    })?;
    if let Err(err) = after_commit() {
        return Err(CatalogHold::hold_no_replay(
            HoldKind::UnknownOutcomeHold,
            Some(reviewed.operation.clone()),
            format!(
                "dedicated catalog committed result uncertain ({err:#}); inspect exact receipt, do not retry"
            ),
        )
        .into_error());
    }
    Ok(receipt)
}

/// Atomically CAS catalog baseline, archive history, insert receipt, clear pending,
/// and append evidence for a fresh generation-1 split commit in a single SQLite transaction.
pub fn settle(
    db: &mut Connection,
    current: &HostSnapshot,
    catalog: &Catalog,
    selected: &FreshSplit,
    reviewed: &Review,
    observed: &ObservedSplitHead,
    before_commit: impl FnOnce() -> Result<()>,
    after_commit: impl FnOnce() -> Result<()>,
) -> Result<(Catalog, Receipt)> {
    let prior = catalog_value(current, catalog)?;
    let wanted = draft_review_fresh(current, &prior, selected, &reviewed.operation)?;
    if &wanted != reviewed {
        if let Ok(CatalogCandidate::Fresh(persisted)) =
            decode_pending_candidate(reviewed, current, &prior)
        {
            hold_ensure(
                &persisted == selected,
                CatalogHold::hold_no_replay(
                    HoldKind::SourceLateDrift,
                    Some(reviewed.operation.clone()),
                    "held physical source identity or prepared digest drifted after pending intent",
                ),
            )?;
        }
        return Err(CatalogHold::reject_op(
            HoldKind::PendingConflictNoReplay,
            &reviewed.operation,
            "reviewed operation/owner/selection mismatch",
        )
        .into_error());
    }
    let draft = FreshDraft::plan_with_verified_prior(
        current,
        current,
        catalog,
        &prior.seal,
        &reviewed.prior_digest,
        selected.clone(),
        None,
    )?;
    let (delta, next_raw) = draft.commit_delta_with_verified_prior(
        current,
        catalog,
        &prior.seal,
        selected,
        observed,
    )?;
    hold_ensure(
        !next_raw.is_empty() && next_raw.len() <= MAX_RECORD,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(reviewed.operation.clone()),
            "dedicated catalog value extent out of bounds",
        ),
    )?;
    let next_gen = i64::try_from(delta.next.generation()).map_err(|_| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(reviewed.operation.clone()),
            "catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    let next = CatalogValue {
        raw: next_raw,
        seal: delta.next_digest.clone(),
        generation: next_gen,
    };
    hold_ensure(
        delta.expected_catalog_digest == prior.seal
            && delta.next_digest == next.seal
            && prior.generation.checked_add(1) == Some(next.generation),
        CatalogHold::reject_op(
            HoldKind::CatalogCasConflict,
            &reviewed.operation,
            "invalid catalog CAS delta",
        ),
    )?;
    let receipt = commit_delta_single_tx(
        db,
        current,
        &prior,
        &next,
        reviewed,
        observed,
        format!("committed fresh gen-1 head for {} -> catalog gen {}", selected.path, next.generation),
        before_commit,
        after_commit,
    )?;
    Ok((delta.next, receipt))
}

/// Atomically CAS catalog baseline, archive history, insert receipt, clear pending,
/// and append evidence for a generation N -> N+1 update in a single SQLite transaction.
pub fn settle_update(
    db: &mut Connection,
    current: &HostSnapshot,
    catalog: &Catalog,
    selected: &UpdateSplit,
    reviewed: &Review,
    observed: &ObservedSplitHead,
    before_commit: impl FnOnce() -> Result<()>,
    after_commit: impl FnOnce() -> Result<()>,
) -> Result<(Catalog, Receipt)> {
    let prior = catalog_value(current, catalog)?;
    let wanted = draft_review_update(current, &prior, selected, &reviewed.operation)?;
    if &wanted != reviewed {
        if let Ok(CatalogCandidate::Update(persisted)) =
            decode_pending_candidate(reviewed, current, &prior)
        {
            if persisted.recipe != selected.recipe {
                return Err(CatalogHold::hold_no_replay(
                    HoldKind::PolicyOrSelectionDrift,
                    Some(reviewed.operation.clone()),
                    "policy/recipe binding drifted after pending update intent",
                )
                .into_error());
            }
            hold_ensure(
                &persisted == selected,
                CatalogHold::hold_no_replay(
                    HoldKind::SourceLateDrift,
                    Some(reviewed.operation.clone()),
                    "held physical source or prior head binding drifted after pending update intent",
                ),
            )?;
        }
        return Err(CatalogHold::reject_op(
            HoldKind::PendingConflictNoReplay,
            &reviewed.operation,
            "reviewed update operation/owner/selection/recipe mismatch",
        )
        .into_error());
    }
    let draft = UpdateDraft::plan_with_verified_prior(
        current,
        current,
        catalog,
        &prior.seal,
        &reviewed.prior_digest,
        selected.clone(),
        &selected.prior_head,
    )?;
    let (delta, next_raw) = draft.commit_delta_with_verified_prior(
        current,
        catalog,
        &prior.seal,
        selected,
        observed,
    )?;
    hold_ensure(
        !next_raw.is_empty() && next_raw.len() <= MAX_RECORD,
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(reviewed.operation.clone()),
            "dedicated catalog value extent out of bounds",
        ),
    )?;
    let next_gen = i64::try_from(delta.next.generation()).map_err(|_| {
        CatalogHold::hold_no_replay(
            HoldKind::StorageIntegrityDrift,
            Some(reviewed.operation.clone()),
            "catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    let next = CatalogValue {
        raw: next_raw,
        seal: delta.next_digest.clone(),
        generation: next_gen,
    };
    hold_ensure(
        delta.expected_catalog_digest == prior.seal
            && delta.next_digest == next.seal
            && prior.generation.checked_add(1) == Some(next.generation),
        CatalogHold::reject_op(
            HoldKind::CatalogCasConflict,
            &reviewed.operation,
            "invalid update catalog CAS delta",
        ),
    )?;
    let receipt = commit_delta_single_tx(
        db,
        current,
        &prior,
        &next,
        reviewed,
        observed,
        format!(
            "committed update head gen {} -> {} for {} -> catalog gen {}",
            selected.prior_head.generation,
            observed.generation,
            selected.path,
            next.generation
        ),
        before_commit,
        after_commit,
    )?;
    Ok((delta.next, receipt))
}

/// Production R2-4 settlement entry point: verifies `RemoteHeadEvidence`
/// (HTTP 200/201, strong quoted ETag, verified body digest, conditional header,
/// and optional recipe binding) before executing the single-transaction SQLite CAS.
pub fn settle_with_remote_evidence(
    db: &mut Connection,
    current: &HostSnapshot,
    catalog: &Catalog,
    candidate: &CatalogCandidate,
    reviewed: &Review,
    evidence: &RemoteHeadEvidence,
) -> Result<(Catalog, Receipt)> {
    match candidate {
        CatalogCandidate::Fresh(fresh) => {
            evidence.validate(current, None)?;
            settle(
                db,
                current,
                catalog,
                fresh,
                reviewed,
                &evidence.observed,
                || Ok(()),
                || Ok(()),
            )
        }
        CatalogCandidate::Update(update) => {
            evidence.validate(current, Some(&update.prior_head.etag))?;
            if let Some(ev_recipe) = &evidence.recipe {
                hold_ensure(
                    ev_recipe == &update.recipe,
                    CatalogHold::hold_no_replay(
                        HoldKind::PolicyOrSelectionDrift,
                        Some(reviewed.operation.clone()),
                        "remote head evidence recipe does not match prepared update recipe",
                    ),
                )?;
            }
            settle_update(
                db,
                current,
                catalog,
                update,
                reviewed,
                &evidence.observed,
                || Ok(()),
                || Ok(()),
            )
        }
    }
}

/// Durably append a typed HOLD event into `cs_s3_evidence_v1` without altering
/// the catalog baseline or clearing any active pending intent.
pub fn record_hold(
    db: &mut Connection,
    current: &HostSnapshot,
    hold: &CatalogHold,
) -> Result<EvidenceRecord> {
    let op = hold
        .operation
        .clone()
        .filter(|s| is_valid_digest_hex(s))
        .unwrap_or_else(|| hash(hold.message.as_bytes()));
    let detail_digest = hash(&bytes(hold)?);
    write_tx(db, Some(&op), |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, _catalog, baseline) = read_stored_baseline(tx, current)?;
        let (rec, _) = append_evidence(
            tx,
            &op,
            EvidenceKind::HoldRecorded,
            &owner_digest,
            baseline.generation,
            &baseline.seal,
            &detail_digest,
            format!("{:?}/{:?}: {}", hold.kind, hold.disposition, hold.message),
        )?;
        verify_evidence_tip(tx, &owner_digest)?;
        Ok(rec)
    })
}

/// Cold-load and cryptographically verify the current catalog directly from disk
/// (read-only transaction, zero writes).
pub fn inspect_current_catalog(db: &Connection, current: &HostSnapshot) -> Result<Catalog> {
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, catalog, baseline) = read_stored_baseline(tx, current)?;
        let hist_ok = verify_history_snapshot_exact(tx, &owner_digest, &baseline)?;
        hold_ensure(
            hist_ok,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                "current catalog does not match history table snapshot",
            ),
        )?;
        verify_evidence_tip(tx, &owner_digest)?;
        Ok(catalog)
    })
}

/// Read and cryptographically verify any committed catalog generation (old or new)
/// from `cs_s3_history_v1` (read-only transaction, zero writes).
pub fn inspect_catalog_generation(
    db: &Connection,
    current: &HostSnapshot,
    generation: u64,
) -> Result<Option<Catalog>> {
    let gen_i64 = i64::try_from(generation).map_err(|_| {
        CatalogHold::reject(
            HoldKind::StorageIntegrityDrift,
            "requested catalog generation exceeds SQLite integer",
        )
        .into_error()
    })?;
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, _cur, baseline) = read_stored_baseline(tx, current)?;
        hold_ensure(
            gen_i64 <= baseline.generation,
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "requested catalog generation exceeds current committed generation",
            ),
        )?;
        verify_evidence_tip(tx, &owner_digest)?;
        Ok(read_history_snapshot(tx, current, &owner_digest, gen_i64)?.map(|(c, _)| c))
    })
}

/// Read-only inspection of pending intent against an expected in-memory `Catalog`
/// (exact signature inherited from `ba36e7e`).
pub fn inspect_pending(
    db: &Connection,
    current: &HostSnapshot,
    catalog: &Catalog,
) -> Result<Option<Review>> {
    let value = catalog_value(current, catalog)?;
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest) = exact_baseline(tx, current, &value)?;
        verify_evidence_tip(tx, &owner_digest)?;
        let p = pending(tx)?;
        if let Some(v) = &p {
            hold_ensure(
                v.prior_digest == value.seal && v.prior_generation == value.generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(v.operation.clone()),
                    "pending predecessor changed",
                ),
            )?;
        }
        Ok(p)
    })
}

/// Cold read-only inspection returning both the verified current `Catalog` and any
/// active pending `Review` without needing prior in-memory state.
pub fn inspect_pending_cold(
    db: &Connection,
    current: &HostSnapshot,
) -> Result<(Catalog, Option<Review>)> {
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, catalog, value) = read_stored_baseline(tx, current)?;
        verify_evidence_tip(tx, &owner_digest)?;
        let p = pending(tx)?;
        if let Some(v) = &p {
            hold_ensure(
                v.prior_digest == value.seal && v.prior_generation == value.generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(v.operation.clone()),
                    "pending predecessor does not match current baseline",
                ),
            )?;
        }
        Ok((catalog, p))
    })
}

/// Read-only inspection verifying whether a reviewed operation is the exact current
/// committed catalog generation matching an independently observed remote head
/// (exact signature inherited from `ba36e7e`).
pub fn inspect_committed(
    db: &Connection,
    current: &HostSnapshot,
    catalog: &Catalog,
    reviewed: &Review,
    observed: &ObservedSplitHead,
) -> Result<Option<Receipt>> {
    checked_raw(&reviewed.draft_raw, &reviewed.draft_digest)?;
    hold_ensure(
        is_valid_digest_hex(&reviewed.operation)
            && is_valid_digest_hex(&reviewed.prior_digest)
            && reviewed.prior_generation >= 0,
        CatalogHold::reject(
            HoldKind::PendingConflictNoReplay,
            "invalid reviewed receipt identity",
        ),
    )?;
    let value = catalog_value(current, catalog)?;
    let observed_digest = hash(&bytes(observed)?);
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest) = exact_baseline(tx, current, &value)?;
        verify_evidence_tip(tx, &owner_digest)?;
        let Some(r) = read_receipt(tx, &reviewed.operation)? else {
            return Ok(None);
        };
        hold_ensure(
            r.owner_digest == owner_digest
                && r.draft_digest == reviewed.draft_digest
                && r.prior_catalog_digest == reviewed.prior_digest
                && r.prior_generation == reviewed.prior_generation
                && r.next_catalog_digest == value.seal
                && r.next_generation == value.generation
                && r.observed_digest == observed_digest
                && pending(tx)?.is_none(),
            CatalogHold::hold_no_replay(
                HoldKind::PartialStateHold,
                Some(reviewed.operation.clone()),
                "receipt is not exact current reviewed commit",
            ),
        )?;
        Ok(Some(r))
    })
}

/// Read-only verification and export of the entire hash-chained evidence index.
pub fn inspect_evidence_index(
    db: &Connection,
    current: &HostSnapshot,
) -> Result<Vec<EvidenceRecord>> {
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, _catalog, _value) = read_stored_baseline(tx, current)?;
        verify_evidence_chain(tx, &owner_digest)
    })
}

/// Independent remote head observation supplied by R2-4 to `reconcile_readonly`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteObservation<'a> {
    /// Remote head was independently verified absent (e.g. exact 404).
    ConfirmedAbsent,
    /// Remote head was independently read back and authenticated.
    ConfirmedHead(&'a ObservedSplitHead),
    /// Remote state is unknown (disconnect, timeout, ambiguous HTTP response).
    Unknown,
}

/// Typed result of a strictly read-only crash/disconnect reconciliation pass.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    /// Clean state with no active pending intent.
    Clean {
        catalog_generation: u64,
        catalog_digest: String,
    },
    /// Operation already durably committed locally and matches observed remote head.
    AlreadyCommitted {
        receipt: Receipt,
        catalog_generation: u64,
        catalog_digest: String,
    },
    /// Pending intent exists, and remote head is confirmed absent (never auto-replayed).
    PendingRemoteAbsent {
        pending: Review,
        catalog_generation: u64,
        catalog_digest: String,
    },
    /// Pending intent exists, and remote head proves exact prepared candidate.
    /// Caller may perform one explicit single-tx CAS settle (never mutated during reconcile).
    PendingReadyToSettle {
        pending: Review,
        catalog_generation: u64,
        catalog_digest: String,
    },
    /// Typed protective HOLD: unknown remote outcome, partial state, rival head, or mismatch.
    /// NEVER overwrite old catalog, NEVER replay, NEVER fall back to Raw.
    Hold(CatalogHold),
}

/// Strictly read-only post-crash / post-disconnect reconciliation entry point.
/// Performs ZERO writes to SQLite and never re-emits remote operations or falls back to Raw.
pub fn reconcile_readonly(
    db: &Connection,
    current: &HostSnapshot,
    reviewed: Option<&Review>,
    remote: RemoteObservation<'_>,
) -> Result<ReconcileOutcome> {
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let (_, owner_digest, catalog, baseline) = read_stored_baseline(tx, current)?;
        verify_evidence_chain(tx, &owner_digest)?;
        let hist = read_history_snapshot(tx, current, &owner_digest, baseline.generation)?;
        hold_ensure(
            hist.as_ref().map(|(_, v)| v) == Some(&baseline),
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                "current catalog does not match history snapshot",
            ),
        )?;
        let active_pending = pending(tx)?;

        if let Some(p) = active_pending {
            if p.prior_digest != baseline.seal || p.prior_generation != baseline.generation {
                return Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(p.operation),
                    "pending predecessor does not match current catalog baseline",
                )));
            }
            if let Some(expected_rev) = reviewed {
                if expected_rev != &p {
                    return Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                        HoldKind::PendingConflictNoReplay,
                        Some(p.operation),
                        "active pending intent does not match caller reviewed operation",
                    )));
                }
            }
            let candidate = decode_pending_candidate(&p, current, &baseline)?;
            return match remote {
                RemoteObservation::Unknown => {
                    Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                        HoldKind::UnknownOutcomeHold,
                        Some(p.operation),
                        "remote head outcome unknown while pending intent exists; hold, do not replay",
                    )))
                }
                RemoteObservation::ConfirmedAbsent => {
                    match &candidate {
                        CatalogCandidate::Fresh(_) => Ok(ReconcileOutcome::PendingRemoteAbsent {
                            pending: p,
                            catalog_generation: catalog.generation(),
                            catalog_digest: baseline.seal,
                        }),
                        CatalogCandidate::Update(_) => {
                            // For an update, prior head vanishing remotely is unexpected partial/drift!
                            Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                                HoldKind::PartialStateHold,
                                Some(p.operation),
                                "remote head unexpectedly absent during pending update; preserve old catalog",
                            )))
                        }
                    }
                }
                RemoteObservation::ConfirmedHead(obs) => {
                    let check = match &candidate {
                        CatalogCandidate::Fresh(fresh) => FreshDraft::plan(
                            current,
                            current,
                            &catalog,
                            &baseline.seal,
                            fresh.clone(),
                            None,
                        )
                        .and_then(|d| d.observed_commit_delta(current, &catalog, fresh, obs)),
                        CatalogCandidate::Update(update) => {
                            if obs == &update.prior_head {
                                // Remote head is still strictly at prior generation (PUT never took effect)
                                return Ok(ReconcileOutcome::PendingRemoteAbsent {
                                    pending: p,
                                    catalog_generation: catalog.generation(),
                                    catalog_digest: baseline.seal,
                                });
                            }
                            UpdateDraft::plan(
                                current,
                                current,
                                &catalog,
                                &baseline.seal,
                                update.clone(),
                                &update.prior_head,
                            )
                            .and_then(|d| d.observed_commit_delta(current, &catalog, update, obs))
                        }
                    };
                    match check {
                        Ok(_) => Ok(ReconcileOutcome::PendingReadyToSettle {
                            pending: p,
                            catalog_generation: catalog.generation(),
                            catalog_digest: baseline.seal,
                        }),
                        Err(err) => {
                            let hold = extract_hold(&err)
                                .cloned()
                                .map(|mut h| {
                                    h.disposition = HoldDisposition::HoldNoReplay;
                                    h.operation = Some(p.operation.clone());
                                    h
                                })
                                .unwrap_or_else(|| {
                                    CatalogHold::hold_no_replay(
                                        HoldKind::RemoteEvidenceMismatch,
                                        Some(p.operation.clone()),
                                        format!(
                                            "observed remote head does not prove pending candidate: {err:#}"
                                        ),
                                    )
                                });
                            Ok(ReconcileOutcome::Hold(hold))
                        }
                    }
                }
            };
        }

        // No active pending intent on disk.
        if let Some(rev) = reviewed {
            checked_raw(&rev.draft_raw, &rev.draft_digest)?;
            let Some(receipt) = read_receipt(tx, &rev.operation)? else {
                return Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                    HoldKind::UnknownOutcomeHold,
                    Some(rev.operation.clone()),
                    "reviewed operation has neither pending intent nor committed receipt",
                )));
            };
            let matches_review = receipt.owner_digest == owner_digest
                && receipt.draft_digest == rev.draft_digest
                && receipt.prior_catalog_digest == rev.prior_digest
                && receipt.prior_generation == rev.prior_generation;
            if !matches_review {
                return Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(rev.operation.clone()),
                    "stored receipt does not match reviewed operation identity",
                )));
            }
            let hist_match = read_history_snapshot(tx, current, &owner_digest, receipt.next_generation)?
                .is_some_and(|(_, v)| v.seal == receipt.next_catalog_digest);
            if !hist_match {
                return Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    Some(rev.operation.clone()),
                    "committed receipt generation missing or drifted in history table",
                )));
            }
            return match remote {
                RemoteObservation::ConfirmedHead(obs) => {
                    let obs_digest = hash(&bytes(obs)?);
                    if receipt.observed_digest == obs_digest {
                        Ok(ReconcileOutcome::AlreadyCommitted {
                            receipt,
                            catalog_generation: catalog.generation(),
                            catalog_digest: baseline.seal,
                        })
                    } else {
                        Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                            HoldKind::RemoteEvidenceMismatch,
                            Some(rev.operation.clone()),
                            "observed remote head differs from committed receipt",
                        )))
                    }
                }
                RemoteObservation::Unknown | RemoteObservation::ConfirmedAbsent => {
                    Ok(ReconcileOutcome::Hold(CatalogHold::hold_no_replay(
                        HoldKind::UnknownOutcomeHold,
                        Some(rev.operation.clone()),
                        "local receipt exists but remote head could not be confirmed matching",
                    )))
                }
            };
        }

        Ok(ReconcileOutcome::Clean {
            catalog_generation: catalog.generation(),
            catalog_digest: baseline.seal,
        })
    })
}

// A successful decode is a local observation only, never permission for a
// provider submission. Receipt qualification and pending read are in one snapshot.
#[allow(dead_code)]
pub(crate) struct ColdInspection {
    pub(crate) catalog: Catalog,
    pub(crate) pending: Option<Review>,
    pub(crate) committed: Option<Receipt>,
}

#[allow(dead_code)]
pub(crate) fn cold_inspect(
    db: &Connection,
    current: &HostSnapshot,
    reviewed: Option<(&Review, &ObservedSplitHead)>,
) -> Result<ColdInspection> {
    read_tx(db, |tx| {
        verify_schema(tx, SchemaKind::V2)?;
        let stored = stored_baseline(tx, current)?;
        let (_, owner_digest) = owner_value(current)?;
        verify_evidence_tip(tx, &owner_digest)?;
        let catalog = Catalog::recover_cold(current, &stored.raw, &stored.seal, stored.generation)?;
        let p = pending(tx)?;
        if let Some(v) = &p {
            hold_ensure(
                v.prior_digest == stored.seal && v.prior_generation == stored.generation,
                CatalogHold::hold_no_replay(
                    HoldKind::PartialStateHold,
                    Some(v.operation.clone()),
                    "cold pending predecessor changed",
                ),
            )?;
            // Recover only a candidate shape, not an owner or remote observation.
            let (_domain, _op, _host, _prior, _gen, selected): (
                serde::de::IgnoredAny,
                serde::de::IgnoredAny,
                serde::de::IgnoredAny,
                serde::de::IgnoredAny,
                serde::de::IgnoredAny,
                FreshSplit,
            ) = serde_json::from_slice(&v.draft_raw)?;
            hold_ensure(
                draft_review_fresh(current, &stored, &selected, &v.operation)? == *v,
                CatalogHold::hold_no_replay(
                    HoldKind::StorageIntegrityDrift,
                    Some(v.operation.clone()),
                    "cold pending canonical review mismatch",
                ),
            )?;
            FreshDraft::plan(current, current, &catalog, &stored.seal, selected, None)?;
            hold_ensure(
                read_receipt(tx, &v.operation)?.is_none(),
                CatalogHold::hold_no_replay(
                    HoldKind::PendingConflictNoReplay,
                    Some(v.operation.clone()),
                    "cold pending already has receipt",
                ),
            )?;
        }
        let committed = if let Some((review, observed)) = reviewed {
            checked_raw(&review.draft_raw, &review.draft_digest)?;
            hold_ensure(
                is_valid_digest_hex(&review.operation)
                    && is_valid_digest_hex(&review.prior_digest)
                    && review.prior_generation >= 0,
                CatalogHold::reject(
                    HoldKind::PendingConflictNoReplay,
                    "invalid cold reviewed identity",
                ),
            )?;
            if let Some(r) = read_receipt(tx, &review.operation)? {
                hold_ensure(
                    p.is_none()
                        && r.owner_digest == owner_digest
                        && r.draft_digest == review.draft_digest
                        && r.prior_catalog_digest == review.prior_digest
                        && r.prior_generation == review.prior_generation
                        && r.next_catalog_digest == stored.seal
                        && r.next_generation == stored.generation
                        && r.observed_digest == hash(&bytes(observed)?)
                        && catalog.contains_exact_head(current, observed)?,
                    CatalogHold::hold_no_replay(
                        HoldKind::PartialStateHold,
                        Some(review.operation.clone()),
                        "cold receipt not exact current reviewed commit",
                    ),
                )?;
                Some(r)
            } else {
                None
            } // No receipt is not proof of absence or a retry permit.
        } else {
            None
        };
        Ok(ColdInspection {
            catalog,
            pending: p,
            committed,
        })
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    fn h(c: char) -> String {
        c.to_string().repeat(64)
    }
    fn owner() -> HostSnapshot {
        HostSnapshot {
            binding_digest: h('a'),
            destination_digest: h('b'),
            root_identity_digest: h('c'),
            state_identity_digest: h('d'),
            owner_record_digest: h('e'),
            index_epoch_digest: h('f'),
            repo_id: h('1'),
            qualification_digest: h('2'),
            operator_root: "/fixture-private/".into(),
            selection_revision: 4,
            policy_revision: 5,
            split_revision: 6,
        }
    }
    fn selected(path: &str, id: char) -> FreshSplit {
        FreshSplit {
            path: path.into(),
            logical_id: h(id),
            source_identity_digest: h(id),
            logical_digest: h('3'),
            logical_bytes: 131_089,
            prepared_manifest_digest: h('4'),
            prepared_head_digest: h('5'),
        }
    }
    fn observed(host: &HostSnapshot, s: &FreshSplit) -> ObservedSplitHead {
        ObservedSplitHead {
            key: format!(
                ".cloudsync-direct/processor-v1/s3-split/{}/{}/{}/head",
                host.binding_digest, host.repo_id, s.logical_id
            ),
            generation: 1,
            path: s.path.clone(),
            logical_id: s.logical_id.clone(),
            source_identity_digest: s.source_identity_digest.clone(),
            logical_digest: s.logical_digest.clone(),
            logical_bytes: s.logical_bytes,
            manifest_digest: s.prepared_manifest_digest.clone(),
            head_digest: s.prepared_head_digest.clone(),
            etag: "\"fixture-etag\"".into(),
            policy_revision: host.policy_revision,
            split_revision: host.split_revision,
        }
    }
    struct Fixture {
        _temp: tempfile::TempDir,
        path: PathBuf,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let private = temp.path().join("dedicated");
            cloudsync_base::managed_local_security::create_private(&private)?;
            let path = private.join("catalog.sqlite");
            let file = cloudsync_base::managed_local_security::open_move_locked(&path, true)?;
            drop(file);
            cloudsync_base::managed_local_security::private_file(&path)?;
            Ok(Self { _temp: temp, path })
        }
        fn writer(&self) -> Result<Connection> {
            open_existing_writer(
                &self.path,
                StoreConfig {
                    journal_mode: JournalMode::Delete,
                    busy_timeout_ms: 5_000,
                },
            )
        }
        fn reader(&self) -> Result<Connection> {
            cold(&self.path)?;
            open_readonly(&self.path)
        }
    }
    fn cold(path: &Path) -> Result<()> {
        for suffix in ["-wal", "-shm", "-journal"] {
            let side = PathBuf::from(format!("{}{suffix}", path.display()));
            anyhow::ensure!(!side.try_exists()?, "unexpected synthetic sidecar");
        }
        Ok(())
    }
    fn ready(
        db: &mut Connection,
        host: &HostSnapshot,
        catalog: &Catalog,
        s: &FreshSplit,
        op: char,
    ) -> Result<Review> {
        begin(
            db,
            host,
            host,
            catalog,
            &catalog.sealed_digest(host)?,
            s,
            None,
            &h(op),
        )
    }

    #[test]
    fn direct_s3_local_catalog_two_fresh_commits_and_readonly_reopen() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner();
        let a = selected("docs/a", '7');
        let b = selected("docs/b", '8');
        let mut db = f.writer()?;
        let empty = initialize(&mut db, &host)?;
        assert!(initialize(&mut db, &host).is_err());
        let p = ready(&mut db, &host, &empty, &a, '9')?;
        drop(db);
        cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        let ro = f.reader()?;
        assert_eq!(inspect_pending(&ro, &host, &empty)?.as_ref(), Some(&p));
        assert!(inspect_committed(&ro, &host, &empty, &p, &observed(&host, &a))?.is_none());
        drop(ro);
        cold(&f.path)?;
        assert_eq!(std::fs::read(&f.path)?, before);
        let mut db = f.writer()?;
        let (one, receipt) = settle(
            &mut db,
            &host,
            &empty,
            &a,
            &p,
            &observed(&host, &a),
            || Ok(()),
            || Ok(()),
        )?;
        assert!(ready(&mut db, &host, &one, &a, '9').is_err());
        assert!(ready(&mut db, &host, &one, &b, '9').is_err());
        let next = ready(&mut db, &host, &one, &b, 'a')?;
        let (two, second_receipt) = settle(
            &mut db,
            &host,
            &one,
            &b,
            &next,
            &observed(&host, &b),
            || Ok(()),
            || Ok(()),
        )?;
        assert_eq!(receipt.next_generation, 1);
        assert_eq!(second_receipt.next_generation, 2);
        drop(db);
        cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        let ro = f.reader()?;
        assert!(inspect_pending(&ro, &host, &two)?.is_none());
        assert_eq!(
            inspect_committed(&ro, &host, &two, &next, &observed(&host, &b))?,
            Some(second_receipt)
        );
        assert!(inspect_committed(&ro, &host, &two, &p, &observed(&host, &a)).is_err());
        drop(ro);
        cold(&f.path)?;
        assert_eq!(std::fs::read(&f.path)?, before);
        Ok(())
    }

    #[test]
    fn direct_s3_local_catalog_stale_owner_intent_and_head_hold() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner();
        let a = selected("docs/a", '7');
        let mut db = f.writer()?;
        let empty = initialize(&mut db, &host)?;
        let p = ready(&mut db, &host, &empty, &a, '9')?;
        for i in 0..5 {
            let mut changed = host.clone();
            match i {
                0 => changed.owner_record_digest = h('8'),
                1 => changed.index_epoch_digest = h('8'),
                2 => changed.selection_revision += 1,
                3 => changed.policy_revision += 1,
                _ => changed.split_revision += 1,
            }
            assert!(inspect_pending(&db, &changed, &empty).is_err());
            assert!(settle(
                &mut db,
                &changed,
                &empty,
                &a,
                &p,
                &observed(&changed, &a),
                || panic!("stale commit"),
                || Ok(())
            )
            .is_err());
        }
        assert!(begin(&mut db, &host, &host, &empty, &h('8'), &a, None, &h('b')).is_err());
        let mut wrong_prior = p.clone();
        wrong_prior.prior_digest = h('8');
        assert!(settle(
            &mut db,
            &host,
            &empty,
            &a,
            &wrong_prior,
            &observed(&host, &a),
            || panic!("wrong prior"),
            || Ok(())
        )
        .is_err());
        let mut altered = p.clone();
        altered.operation = h('b');
        assert!(settle(
            &mut db,
            &host,
            &empty,
            &a,
            &altered,
            &observed(&host, &a),
            || panic!("wrong operation"),
            || Ok(())
        )
        .is_err());
        let mut wrong_head = observed(&host, &a);
        wrong_head.head_digest = h('9');
        assert!(settle(
            &mut db,
            &host,
            &empty,
            &a,
            &p,
            &wrong_head,
            || panic!("wrong head"),
            || Ok(())
        )
        .is_err());
        assert_eq!(inspect_pending(&db, &host, &empty)?, Some(p.clone()));
        assert!(inspect_committed(&db, &host, &empty, &p, &observed(&host, &a))?.is_none());
        db.execute_batch("CREATE TABLE unknown_local_table(dummy TEXT);")?;
        assert!(inspect_pending(&db, &host, &empty).is_err());
        db.execute_batch("DROP TABLE unknown_local_table;")?;
        // Own synthetic corruption: reject oversized dynamic TEXT before String
        // allocation, restore exact original values to reach the next guard.
        let oversized = "a".repeat(4096);
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET owner_digest=?1 WHERE slot=1",
            [&oversized],
        )?;
        let e = inspect_pending(&db, &host, &empty)
            .err()
            .context("oversized owner digest accepted")?;
        assert!(format!("{e:#}").contains("stored extent/type"));
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET owner_digest=?1 WHERE slot=1",
            [owner_value(&host)?.1],
        )?;
        db.execute(
            "UPDATE cs_s3_pending_v1 SET operation=?1 WHERE slot=1",
            [&oversized],
        )?;
        let e = inspect_pending(&db, &host, &empty)
            .err()
            .context("oversized pending operation accepted")?;
        assert!(format!("{e:#}").contains("pending stored extent/type"));
        db.execute(
            "UPDATE cs_s3_pending_v1 SET operation=?1 WHERE slot=1",
            [&p.operation],
        )?;
        let head = observed(&host, &a);
        let (next, receipt) = settle(&mut db, &host, &empty, &a, &p, &head, || Ok(()), || Ok(()))?;
        db.execute(
            "UPDATE cs_s3_receipt_v1 SET record_digest=?1 WHERE operation=?2",
            params![oversized, p.operation],
        )?;
        let e = inspect_committed(&db, &host, &next, &p, &head)
            .err()
            .context("oversized receipt digest accepted")?;
        assert!(format!("{e:#}").contains("receipt stored extent/type"));
        db.execute(
            "UPDATE cs_s3_receipt_v1 SET record_digest=?1 WHERE operation=?2",
            params![hash(&bytes(&receipt)?), p.operation],
        )?;
        assert_eq!(inspect_committed(&db, &host, &next, &p, &head)?, Some(receipt));
        // Keep five table objects but make one schema SQL text oversized.
        let extra = "x".repeat(2048);
        db.execute_batch(&format!(
            "ALTER TABLE cs_s3_receipt_v1 ADD COLUMN {extra} TEXT;"
        ))?;
        let e = inspect_pending(&db, &host, &next)
            .err()
            .context("oversized schema accepted")?;
        assert!(format!("{e:#}").contains("schema text extent/type"));
        Ok(())
    }

    #[test]
    fn direct_s3_local_catalog_checked_rollback_and_lost_result_no_replay() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner();
        let a = selected("docs/a", '7');
        let mut db = f.writer()?;
        let empty = initialize(&mut db, &host)?;
        let p = ready(&mut db, &host, &empty, &a, '9')?;
        let head = observed(&host, &a);
        let reached = std::cell::Cell::new(false);
        let error = settle(
            &mut db,
            &host,
            &empty,
            &a,
            &p,
            &head,
            || {
                reached.set(true);
                anyhow::bail!("fixture before commit")
            },
            || panic!("rollback committed"),
        )
        .err()
        .context("rollback unexpectedly succeeded")?;
        assert!(reached.get() && format!("{error:#}").contains("fixture before commit"));
        drop(db);
        cold(&f.path)?;
        let ro = f.reader()?;
        assert_eq!(inspect_pending(&ro, &host, &empty)?, Some(p.clone()));
        assert!(inspect_committed(&ro, &host, &empty, &p, &head)?.is_none());
        drop(ro);
        cold(&f.path)?;
        let prior = catalog_value(&host, &empty)?;
        let plan = FreshDraft::plan(&host, &host, &empty, &prior.seal, a.clone(), None)?;
        let expected = plan.observed_commit_delta(&host, &empty, &a, &head)?.next;
        let mut db = f.writer()?;
        let reached = std::cell::Cell::new(false);
        let error = settle(
            &mut db,
            &host,
            &empty,
            &a,
            &p,
            &head,
            || Ok(()),
            || {
                reached.set(true);
                anyhow::bail!("fixture result lost")
            },
        )
        .err()
        .context("lost result reported success")?;
        assert!(reached.get() && format!("{error:#}").contains("do not retry"));
        assert_eq!(
            extract_hold(&error).map(|h| h.kind),
            Some(HoldKind::UnknownOutcomeHold)
        );
        drop(db);
        cold(&f.path)?;
        let before = std::fs::read(&f.path)?;
        let ro = f.reader()?;
        assert!(inspect_pending(&ro, &host, &expected)?.is_none());
        assert!(inspect_committed(&ro, &host, &expected, &p, &head)?.is_some());
        drop(ro);
        cold(&f.path)?;
        assert_eq!(std::fs::read(&f.path)?, before);
        let mut db = f.writer()?;
        assert!(settle(
            &mut db,
            &host,
            &empty,
            &a,
            &p,
            &head,
            || panic!("replay reached commit"),
            || Ok(())
        )
        .is_err());
        assert!(inspect_committed(&db, &host, &expected, &p, &head)?.is_some());
        Ok(())
    }

    #[test]
    fn direct_s3_local_catalog_cold_reconstruct_without_memory_and_corruption_hold() -> Result<()> {
        let f = Fixture::new()?;
        let host = owner();
        let selected = selected("docs/a", '7');
        let head = observed(&host, &selected);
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
            drop(ro);
            cold(&f.path)?;
            assert_eq!(std::fs::read(&f.path)?, before);
        }
        // No Catalog survives this scope, including the returned next value.
        {
            let ro = f.reader()?;
            let recovered = cold_inspect(&ro, &host, None)?;
            let old = recovered.catalog;
            drop(ro);
            cold(&f.path)?;
            let mut db = f.writer()?;
            let error = settle(
                &mut db,
                &host,
                &old,
                &selected,
                &review,
                &head,
                || Ok(()),
                || anyhow::bail!("fixture lost commit response"),
            )
            .err()
            .context("expected lost response")?;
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
            assert_eq!(
                recovered.catalog.sealed_digest(&host)?,
                receipt.next_catalog_digest
            );
            let mut changed = host.clone();
            changed.owner_record_digest = h('8');
            assert!(cold_inspect(&ro, &changed, Some((&review, &head))).is_err());
            let mut wrong = head.clone();
            wrong.head_digest = h('9');
            assert!(cold_inspect(&ro, &host, Some((&review, &wrong))).is_err());
        }
        cold(&f.path)?;
        assert_eq!(std::fs::read(&f.path)?, before);
        let mut db = f.writer()?;
        let stored = stored_baseline(&db, &host)?;
        // Digest-only corruption, then canonical-sealed but inconsistent generation,
        // then valid-shaped content with wrong embedded owner scope.
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_digest=?1 WHERE slot=1",
            [h('8')],
        )?;
        assert!(cold_inspect(&db, &host, Some((&review, &head))).is_err());
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_digest=?1,generation=2 WHERE slot=1",
            [&stored.seal],
        )?;
        assert!(cold_inspect(&db, &host, None).is_err());
        let mut malformed: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        malformed["generation"] = 2.into();
        let bad = serde_json::to_vec(&malformed)?;
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2 WHERE slot=1",
            params![bad, hash(&bad)],
        )?;
        assert!(cold_inspect(&db, &host, None).is_err());
        let mut wrong_scope: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        wrong_scope["host_scope"] = h('9').into();
        let bad = serde_json::to_vec(&wrong_scope)?;
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1",
            params![bad, hash(&bad)],
        )?;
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
            db.execute(
                "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1",
                params![bad, hash(&bad)],
            )?;
            assert!(
                cold_inspect(&db, &host, None).is_err(),
                "cold field accepted: {field}"
            );
        }
        let mut wire: serde_json::Value = serde_json::from_slice(&stored.raw)?;
        wire["generation"] = serde_json::json!(65_537);
        let bad = serde_json::to_vec(&wire)?;
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=65537 WHERE slot=1",
            params![bad, hash(&bad)],
        )?;
        assert!(cold_inspect(&db, &host, None).is_err());
        // Duplicate path entries must be rejected while visiting rows, not
        // silently overwritten by the map (including identical row contents).
        let row = serde_json::to_string(&wire["rows"]["docs/a"])?;
        let raw = format!(
            "{{\"host_scope\":{},\"generation\":1,\"rows\":{{\"docs/a\":{row},\"docs/a\":{row}}}}}",
            serde_json::to_string(&wire["host_scope"])?
        )
        .into_bytes();
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=1 WHERE slot=1",
            params![raw, hash(&raw)],
        )?;
        let err = cold_inspect(&db, &host, None)
            .err()
            .context("duplicate row accepted")?;
        assert!(format!("{err:#}").contains("cold row count, duplicate or path"));
        db.execute(
            "UPDATE cs_s3_catalog_v1 SET catalog_raw=?1,catalog_digest=?2,generation=?3 WHERE slot=1",
            params![stored.raw, stored.seal, stored.generation],
        )?;
        assert!(cold_inspect(&db, &host, Some((&review, &head)))?.committed.is_some());
        let mut wrong_review = review.clone();
        wrong_review.draft_digest = h('8');
        assert!(cold_inspect(&db, &host, Some((&wrong_review, &head))).is_err());
        Ok(())
    }
}
