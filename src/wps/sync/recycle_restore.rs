//! Audit a separately observed round trip. Never initiate a restore, release
//! a shield, advance the baseline, or treat a Shell digest as a locator.
use super::{ensure, Connection, OptionalExtension, Result};
#[cfg(any(test, all(windows, debug_assertions, feature = "owned-wps-recycle-fixture")))]
use super::{params, LocalRecycleShield};
#[cfg(any(test, all(windows, debug_assertions, feature = "owned-wps-recycle-fixture")))]
use rusqlite::TransactionBehavior;

pub(super) const DDL: &str = "CREATE TABLE wps_local_restore_verified_v1(
    path TEXT PRIMARY KEY, scope TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
    receipt_digest TEXT NOT NULL, group_id INTEGER NOT NULL, parent_id INTEGER NOT NULL,
    remote_id INTEGER NOT NULL, remote_ver INTEGER NOT NULL, remote_name TEXT NOT NULL,
    local_key TEXT NOT NULL, full_key TEXT NOT NULL, hash TEXT NOT NULL,
    size INTEGER NOT NULL, base_data TEXT NOT NULL,
    UNIQUE(scope,group_id,remote_id), UNIQUE(scope,full_key)
) WITHOUT ROWID";

// Independent post-restore observations supplied by the fixture owner.
// No deserializer, user configuration, or production capability.
#[cfg(any(test, all(windows, debug_assertions, feature = "owned-wps-recycle-fixture")))]
pub(super) struct RestoreEvidence {
    pub(super) path: String,
    pub(super) scope: String,
    pub(super) nonce: String,
    pub(super) receipt_digest: String,
    pub(super) group: i64,
    pub(super) parent: i64,
    pub(super) remote_id: i64,
    pub(super) remote_ver: i64,
    pub(super) remote_name: String,
    pub(super) local_key: String,
    pub(super) full_key: String,
    pub(super) hash: String,
    pub(super) size: u64,
}

pub(super) fn check_history(db: &Connection) -> Result<bool> {
    let schema: Option<(String,String)> = db.query_row(
        "SELECT type,sql FROM main.sqlite_master WHERE name='wps_local_restore_verified_v1' COLLATE NOCASE",
        [], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
    let Some((kind, sql)) = schema else {
        return Ok(false);
    };
    ensure!(
        kind == "table" && sql == DDL,
        "WPS restore history schema differs"
    );
    let mismatch: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.wps_local_restore_verified_v1 r
         LEFT JOIN main.wps_local_recycle_intent_v1 i ON i.path=r.path
         LEFT JOIN main.wps_base b ON b.path=r.path
         WHERE i.phase IS NOT 'observed-current-only' OR i.scope IS NOT r.scope
            OR i.nonce IS NOT r.nonce OR i.receipt_digest IS NOT r.receipt_digest
            OR i.group_id IS NOT r.group_id OR i.parent_id IS NOT r.parent_id
            OR i.remote_id IS NOT r.remote_id OR i.remote_ver IS NOT r.remote_ver
            OR i.remote_name IS NOT r.remote_name OR i.local_key IS NOT r.local_key
            OR i.full_key IS NOT r.full_key OR i.hash IS NOT r.hash OR i.size IS NOT r.size
            OR i.base_data IS NOT r.base_data OR b.data IS NOT r.base_data)",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !mismatch,
        "WPS restore history lost its exact intent or baseline"
    );
    Ok(true)
}

#[cfg(test)]
pub(super) fn record_verified_restore(db: &mut Connection, e: &RestoreEvidence) -> Result<()> {
    persist_restore(db, e, None)
}

#[cfg(any(test, all(windows, debug_assertions, feature = "owned-wps-recycle-fixture")))]
fn persist_restore(db: &mut Connection, e: &RestoreEvidence, prior_raw: Option<&str>) -> Result<()> {
    let sync: i64 = db.query_row("PRAGMA main.synchronous", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    ensure!(
        sync >= 2 && matches!(journal.as_str(), "delete" | "persist" | "truncate" | "wal"),
        "WPS restore requires durable journaling and FULL synchronous mode"
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unsafe_schema: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_master
         WHERE type='trigger' AND tbl_name='wps_local_restore_verified_v1' COLLATE NOCASE)
         OR EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(tbl_name) IN
         ('wps_local_restore_verified_v1','wps_local_recycle_intent_v1','wps_base','wps_meta'))",
        [],
        |r| r.get(0),
    )?;
    ensure!(!unsafe_schema, "WPS restore journal shadow or trigger");
    // Validates canonical IDs, digests, nonce, binding, schema and serialized baseline.
    ensure!(
        LocalRecycleShield::load(&tx)?.active(),
        "WPS restore intent missing"
    );
    if !check_history(&tx)? {
        tx.execute_batch(DDL)?;
    }
    let written = tx.execute(
        "INSERT INTO main.wps_local_restore_verified_v1
         SELECT i.path,i.scope,i.nonce,i.receipt_digest,i.group_id,i.parent_id,
                i.remote_id,i.remote_ver,i.remote_name,i.local_key,i.full_key,i.hash,i.size,i.base_data
         FROM main.wps_local_recycle_intent_v1 i
         JOIN main.wps_base b ON b.path=i.path AND b.data=i.base_data
         WHERE i.phase='observed-current-only' AND i.path=?1 AND i.scope=?2
            AND i.nonce=?3 AND i.receipt_digest=?4 AND i.group_id=?5 AND i.parent_id=?6
            AND i.remote_id=?7 AND i.remote_ver=?8 AND i.remote_name=?9 AND i.local_key=?10
            AND i.full_key=?11 AND i.hash=?12 AND i.size=?13
            AND (?14 IS NULL OR i.base_data=?14)
            AND NOT EXISTS(SELECT 1 FROM main.wps_local_recycle_intent_v1 other
                WHERE other.path<>i.path AND (other.nonce=i.nonce OR other.full_key=i.full_key
                    OR other.local_key=i.local_key OR (other.group_id=i.group_id AND
                    (other.remote_id=i.remote_id OR (other.parent_id=i.parent_id AND other.remote_name=i.remote_name)))))",
        params![e.path,e.scope,e.nonce,e.receipt_digest,e.group,e.parent,e.remote_id,
                e.remote_ver,e.remote_name,e.local_key,e.full_key,e.hash,e.size,prior_raw])?;
    ensure!(
        written == 1,
        "WPS restore observations do not uniquely match the original object and version"
    );
    tx.commit()?;
    Ok(())
}

// Only the isolated Windows fixture may supply a fresh, independently
// enumerated provider item. No lookup by display name or inferred parent.
#[cfg(all(windows, debug_assertions, feature = "owned-wps-recycle-fixture"))]
pub(super) fn audit_round_trip(
    db: &mut Connection,
    owner: &crate::wps_local_recycle_host_adapter::QualifiedLocalRecycle,
    remote: &super::WpsFile,
    nonce: &str,
    receipt_digest: &str,
) -> Result<()> {
    ensure!(
        !remote.deleted
            && remote.ftype == "file"
            && remote.fsize >= 0
            && remote.id > 0
            && remote.fver > 0
            && remote.groupid > 0
            && remote.parentid >= 0,
        "WPS restore needs a live, versioned provider file"
    );
    owner.with_restored_original(|path, scope, local_key, full_key, hash, size| {
        let raw: String = db.query_row(
            "SELECT data FROM main.wps_base WHERE path=?1 AND length(CAST(data AS BLOB))<=1048576",
            [path],
            |row| row.get(0),
        )?;
        let prior: super::Baseline = serde_json::from_str(&raw)?;
        ensure!(
            prior.remote_size == remote.fsize as u64
                && prior.fsha == remote.fsha
                && prior.fver == remote.fver
                && prior.remote_id == remote.id,
            "WPS restored remote revision differs from original"
        );
        persist_restore(
            db,
            &RestoreEvidence {
                path: path.into(),
                scope: scope.into(),
                nonce: nonce.into(),
                receipt_digest: receipt_digest.into(),
                group: remote.groupid,
                parent: remote.parentid,
                remote_id: remote.id,
                remote_ver: remote.fver,
                remote_name: remote.fname.clone(),
                local_key: local_key.into(),
                full_key,
                hash: hash.into(),
                size,
            },
            Some(&raw),
        )
    })
}
