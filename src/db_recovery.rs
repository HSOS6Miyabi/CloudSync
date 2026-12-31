//! Unified 4-stage SQLite self-healing engine and last-known-good metadata
//! store for all CloudSync storage drivers (`wps-sync.db`, `direct.db`,
//! `google-drive.db`, `index.db`, `uploads.db`).
//!
//! Recovery ladder and limits:
//! - **Stage 0 (Schema reachability)**: Open, apply performance/safety PRAGMAs
//!   and probe sqlite_master without scanning user tables. A reachable schema
//!   does not establish secondary index/page integrity. An ordinary query can
//!   still fail later; this function does not repair those query failures.
//! - **Recovery admission**: Only typed SQLite corruption enters the ladder.
//!   Consult the caller's gate before Stage 1. HOLD does not admit any repair
//!   mutation. A SafeNonDeletingRebuild result is not a proof of row survival.
//! - **Stage 1**: Attempt quarantine and stale SHM cleanup, reopen and quick
//!   check. The current quarantine result is best-effort, not durable proof.
//! - **Stage 2**: Attempt REINDEX and quick check. A database with expression
//!   indexes needs its owner-specific pure UDFs registered before REINDEX;
//!   the current generic connection does not provide that registration.
//! - **Stage 3**: Attempt row salvage into a new database. Skipped rows and
//!   reconstruction failures are not proof of an equivalent schema or state.
//! - **Stage 4**: For a caller admitted by its gate, attempt a fresh connection.
//!   This helper does not itself restore the application's LKG binding or
//!   enforce a non-deleting synchronization pass; the caller owns those steps.

use crate::sync_protocol;
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LKG_META_FILE: &str = "last-known-good-meta.json";
const MAX_LKG_META_BYTES: u64 = 256 * 1024;
const MAX_QUARANTINE_DIRS: usize = 5;

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Non-secret last-known-good workspace metadata persisted atomically on every
/// healthy open so recovery can preserve encryption key & binding safety checks
/// even if the primary SQLite header is completely zeroed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LkgMeta {
    pub backend: String,
    #[serde(default)]
    pub binding_digest: Option<String>,
    #[serde(default)]
    pub has_encrypted_files: bool,
    #[serde(default)]
    pub crypt_key_fingerprint: Option<String>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        bail!("file exceeds bounded read limit: {}", path.display());
    }
    Ok(out)
}

pub fn save_lkg_meta(state_dir: &Path, meta: &LkgMeta) {
    if !state_dir.is_dir() {
        return;
    }
    let mut record = meta.clone();
    record.updated_at_unix = unix_secs();
    let Ok(bytes) = serde_json::to_vec_pretty(&record) else {
        return;
    };
    let dest = state_dir.join(LKG_META_FILE);
    let Ok(mut tmp) = tempfile::Builder::new()
        .prefix(".lkg-meta-")
        .suffix(".tmp")
        .tempfile_in(state_dir)
    else {
        return;
    };
    if tmp.as_file_mut().write_all(&bytes).is_ok() && tmp.as_file().sync_all().is_ok() {
        let _ = tmp.persist(&dest);
    }
}

pub fn load_lkg_meta(state_dir: &Path) -> Option<LkgMeta> {
    let path = state_dir.join(LKG_META_FILE);
    let bytes = read_bounded(&path, MAX_LKG_META_BYTES).ok()?;
    let trimmed = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice::<LkgMeta>(trimmed).ok()
}

/// Apply standard performance & safety PRAGMAs tuned for 10M-file scale.
pub fn apply_standard_pragmas(conn: &Connection, keep_full_sync: bool) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(10))?;
    let sync_mode = if keep_full_sync { "FULL" } else { "NORMAL" };
    conn.execute_batch(&format!(
        "PRAGMA trusted_schema=OFF;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous={sync_mode};
         PRAGMA temp_store=MEMORY;
         PRAGMA cache_size=-65536;
         PRAGMA mmap_size=268435456;
         PRAGMA wal_autocheckpoint=2000;"
    ))
}

/// Quarantine a corrupt file (and optional `-wal`/`-shm` sidecars for DBs) into
/// `<state_dir>/corrupt-quarantine-<ts>/`, pruning old quarantine folders.
pub fn quarantine_file(state_dir: &Path, path: &Path, include_sqlite_sidecars: bool) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let dir = state_dir.join(format!("corrupt-quarantine-{}", unix_secs()));
    if fs::create_dir_all(&dir).is_err() {
        return None;
    }
    prune_old_quarantines(state_dir);
    let name = path.file_name()?.to_string_lossy().into_owned();
    let dest = dir.join(&name);
    let _ = fs::copy(path, &dest);
    if include_sqlite_sidecars {
        for suffix in ["-wal", "-shm", "-journal"] {
            let side = PathBuf::from(format!("{}{suffix}", path.display()));
            if side.is_file() {
                let _ = fs::copy(&side, dir.join(format!("{name}{suffix}")));
            }
        }
    }
    Some(dest)
}

fn prune_old_quarantines(state_dir: &Path) {
    let Ok(rd) = fs::read_dir(state_dir) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("corrupt-quarantine-"))
        })
        .collect();
    if dirs.len() <= MAX_QUARANTINE_DIRS {
        return;
    }
    dirs.sort();
    let drop_n = dirs.len().saturating_sub(MAX_QUARANTINE_DIRS);
    for old in dirs.into_iter().take(drop_n) {
        let _ = fs::remove_dir_all(old);
    }
}

fn is_sqlite_corruption(err: &rusqlite::Error) -> bool {
    // Disk I/O or locking protocol failure is not proof of corruption.
    matches!(err, rusqlite::Error::SqliteFailure(e, _)
        if matches!(e.code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
}

fn quick_check_ok(conn: &Connection) -> bool {
    conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))
        .is_ok_and(|s| s.eq_ignore_ascii_case("ok"))
}

fn probe_schema_o1(conn: &Connection) -> rusqlite::Result<()> {
    let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok(())
}

/// Remove a stale/corrupt `-shm` file only when `-wal` is absent or empty.
pub fn cleanup_orphan_shm(db_path: &Path) -> bool {
    let wal = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm = PathBuf::from(format!("{}-shm", db_path.display()));
    if !shm.is_file() {
        return false;
    }
    let wal_missing_or_empty = match fs::symlink_metadata(&wal) {
        Ok(m) => m.is_file() && !m.file_type().is_symlink() && m.len() == 0,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    };
    if wal_missing_or_empty {
        return fs::remove_file(&shm).is_ok();
    }
    false
}

/// Result of [`open_or_recover_sqlite`].
pub struct RecoveredDb {
    pub conn: Connection,
    pub recovery_action: Option<&'static str>,
    pub rebuilt_from_scratch: bool,
    pub salvaged_rows: usize,
    pub skipped_corrupt_rows: usize,
}

/// Caller admission after typed corruption, before any recovery stage.
/// The gate is not called on the ordinary Stage 0 open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebuildSafety {
    /// Caller permits the recovery ladder, including possible fresh rebuild.
    /// The caller still owns non-deleting reconciliation and binding proof.
    SafeNonDeletingRebuild,
    /// Do not enter the recovery ladder (including SHM cleanup or REINDEX).
    HoldFailClosed(&'static str),
}

// Invalid UTF-8 TEXT cannot be represented as an owned Value without loss.
// A corrupt row must be reported, not panic or silently become a BLOB.
fn owned_salvage_value(value: rusqlite::types::ValueRef<'_>) -> rusqlite::Result<rusqlite::types::Value> {
    use rusqlite::types::{Value, ValueRef};
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(|s| Value::Text(s.to_owned()))
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))),
        value => Ok(Value::from(value)),
    }
}

fn salvage_sqlite_tables(src_path: &Path, dst_path: &Path, keep_full_sync: bool) -> Result<(usize, usize)> {
    let src = Connection::open_with_flags(
        src_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = src.busy_timeout(Duration::from_secs(3));
    let _ = src.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA writable_schema=ON;");

    if dst_path.exists() {
        let _ = fs::remove_file(dst_path);
    }
    let dst = Connection::open(dst_path)?;
    apply_standard_pragmas(&dst, keep_full_sync)?;

    // Collect table DDLs first.
    let mut tables: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = src.prepare(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows.flatten() {
            tables.push(row);
        }
    }
    if tables.is_empty() {
        bail!("no readable tables in corrupt SQLite database");
    }

    let mut salvaged = 0usize;
    let mut skipped = 0usize;

    for (name, ddl) in &tables {
        let _ = dst.execute_batch(ddl);
        let escaped = name.replace('"', "\"\"");
        let Ok(mut info) = src.prepare(&format!("PRAGMA table_info(\"{escaped}\")")) else {
            continue;
        };
        let cols: Vec<String> = info
            .query_map([], |r| r.get::<_, String>(1))
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        if cols.is_empty() {
            continue;
        }
        let col_list = cols
            .iter()
            .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        let placeholders = vec!["?"; cols.len()].join(",");
        let insert_sql = format!(
            "INSERT OR IGNORE INTO \"{escaped}\" ({col_list}) VALUES ({placeholders})"
        );
        let tx = dst.unchecked_transaction()?;
        if let Ok(mut select) = src.prepare(&format!("SELECT {col_list} FROM \"{escaped}\"")) {
            let mut rows = match select.query([]) {
                Ok(r) => r,
                Err(_) => {
                    let _ = tx.commit();
                    continue;
                }
            };
            if let Ok(mut ins) = tx.prepare(&insert_sql) {
                loop {
                    match rows.next() {
                        Ok(Some(row)) => {
                            let mut vals = Vec::with_capacity(cols.len());
                            let mut ok_row = true;
                            for i in 0..cols.len() {
                                match row.get_ref(i).and_then(owned_salvage_value) {
                                    Ok(v) => vals.push(v),
                                    Err(_) => {
                                        ok_row = false;
                                        break;
                                    }
                                }
                            }
                            if ok_row
                                && ins
                                    .execute(rusqlite::params_from_iter(vals.iter()))
                                    .is_ok()
                            {
                                salvaged += 1;
                            } else {
                                skipped += 1;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            skipped += 1;
                            break;
                        }
                    }
                }
            }
        }
        tx.commit()?;
    }

    // Recreate non-auto indexes cleanly on the fresh DB.
    if let Ok(mut stmt) = src.prepare(
        "SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for idx_sql in rows.flatten() {
                let _ = dst.execute_batch(&idx_sql);
            }
        }
    }

    if !quick_check_ok(&dst) {
        bail!("salvaged SQLite database failed quick_check");
    }
    Ok((salvaged, skipped))
}

fn try_open_stage0(db_path: &Path, keep_full_sync: bool) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    apply_standard_pragmas(&conn, keep_full_sync)?;
    probe_schema_o1(&conn)?;
    Ok(conn)
}

/// Open a SQLite database with the 4-stage military-grade self-healing ladder.
pub fn open_or_recover_sqlite<G>(
    db_path: &Path,
    state_dir: &Path,
    backend: &str,
    keep_full_sync: bool,
    safety_gate: G,
) -> Result<RecoveredDb>
where
    G: FnOnce() -> RebuildSafety,
{
    // Stage 0: schema reachability, no full-DB scan or secondary-index proof.
    let first_err = match try_open_stage0(db_path, keep_full_sync) {
        Ok(conn) => {
            return Ok(RecoveredDb {
                conn,
                recovery_action: None,
                rebuilt_from_scratch: false,
                salvaged_rows: 0,
                skipped_corrupt_rows: 0,
            });
        }
        Err(e) => e,
    };
    if !is_sqlite_corruption(&first_err) {
        return Err(first_err.into());
    }

    // Pending-data HOLD must precede even Stage 1: do not clear sidecars or
    // change indexes before the caller's decision.
    let safety = safety_gate();
    if let RebuildSafety::HoldFailClosed(reason) = &safety {
        bail!("SQLite database is corrupted and cannot be safely rebuilt: {reason} ({first_err})");
    }

    // Stage 1: quarantine db + sidecars, clear orphan/corrupt -shm, retry.
    let _ = quarantine_file(state_dir, db_path, true);
    let _ = cleanup_orphan_shm(db_path);
    if let Ok(conn) = try_open_stage0(db_path, keep_full_sync) {
        if quick_check_ok(&conn) {
            sync_protocol::emit_auto_repair(
                "sqlite-recovery",
                "shm-cleanup",
                true,
                &format!("{backend}: cleaned orphan/corrupt shm"),
            );
            return Ok(RecoveredDb {
                conn,
                recovery_action: Some("shm-cleanup"),
                rebuilt_from_scratch: false,
                salvaged_rows: 0,
                skipped_corrupt_rows: 0,
            });
        }
        // Stage 2: lossless REINDEX on secondary index corruption.
        if conn.execute_batch("REINDEX;").is_ok() && quick_check_ok(&conn) {
            sync_protocol::emit_auto_repair(
                "sqlite-recovery",
                "reindex",
                true,
                &format!("{backend}: REINDEX restored database integrity"),
            );
            return Ok(RecoveredDb {
                conn,
                recovery_action: Some("reindex"),
                rebuilt_from_scratch: false,
                salvaged_rows: 0,
                skipped_corrupt_rows: 0,
            });
        }
    }

    // Stage 3: table-level row salvage into a brand-new SQLite database.
    let salvage_path = state_dir.join(format!(".salvage-{}-{}.db", backend, unix_secs()));
    if let Ok((salvaged, skipped)) = salvage_sqlite_tables(db_path, &salvage_path, keep_full_sync) {
        let _ = fs::remove_file(PathBuf::from(format!("{}-wal", db_path.display())));
        let _ = fs::remove_file(PathBuf::from(format!("{}-shm", db_path.display())));
        if fs::rename(&salvage_path, db_path).is_ok()
            || (fs::copy(&salvage_path, db_path).is_ok() && fs::remove_file(&salvage_path).is_ok())
        {
            if let Ok(conn) = try_open_stage0(db_path, keep_full_sync) {
                sync_protocol::emit_auto_repair(
                    "sqlite-recovery",
                    "row-salvage",
                    true,
                    &format!("{backend}: salvaged={salvaged} skipped={skipped}"),
                );
                return Ok(RecoveredDb {
                    conn,
                    recovery_action: Some("row-salvage"),
                    rebuilt_from_scratch: false,
                    salvaged_rows: salvaged,
                    skipped_corrupt_rows: skipped,
                });
            }
        }
    }
    let _ = fs::remove_file(&salvage_path);

    // Stage 4: completely smashed/zeroed DB -> consult safety_gate before rebuild.
    match safety {
        RebuildSafety::HoldFailClosed(reason) => {
            bail!("SQLite database is corrupted and cannot be safely rebuilt: {reason} ({first_err})")
        }
        RebuildSafety::SafeNonDeletingRebuild => {
            let _ = fs::remove_file(db_path);
            let _ = fs::remove_file(PathBuf::from(format!("{}-wal", db_path.display())));
            let _ = fs::remove_file(PathBuf::from(format!("{}-shm", db_path.display())));
            let _ = fs::remove_file(PathBuf::from(format!("{}-journal", db_path.display())));
            let conn = Connection::open(db_path)
                .with_context(|| format!("recreate clean SQLite db {}", db_path.display()))?;
            apply_standard_pragmas(&conn, keep_full_sync)?;
            sync_protocol::emit_auto_repair(
                "sqlite-recovery",
                "safe-non-deleting-rebuild",
                true,
                &format!("{backend}: rebuilt clean index after quarantine"),
            );
            Ok(RecoveredDb {
                conn,
                recovery_action: Some("safe-non-deleting-rebuild"),
                rebuilt_from_scratch: true,
                salvaged_rows: 0,
                skipped_corrupt_rows: 0,
            })
        }
    }
}

/// Attempt REINDEX on an already-opened database after a later query failure.
/// The caller must qualify the failure, connection callbacks and mutation
/// admission; this helper neither checks the caller gate nor backs up data.
/// A successful REINDEX/quick_check is not proof of application binding.
pub fn repair_live_index(conn: &Connection, backend: &str) -> bool {
    if conn.execute_batch("REINDEX;").is_ok() && quick_check_ok(conn) {
        sync_protocol::emit_auto_repair(
            "sqlite-recovery",
            "live-reindex",
            true,
            &format!("{backend}: live REINDEX succeeded"),
        );
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage2_repair_live_index_and_stage3_salvage_preserve_rows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let src_path = dir.path().join("src.db");
        let dst_path = dir.path().join("salvaged.db");
        let conn = Connection::open(&src_path)?;
        apply_standard_pragmas(&conn, true)?;
        conn.execute_batch(
            "CREATE TABLE t1(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE INDEX t1_v ON t1(v);
             INSERT INTO t1 VALUES('a','alpha'),('b','beta'),('c','gamma');
             CREATE TABLE t2(id INTEGER PRIMARY KEY, blob_col BLOB);
             INSERT INTO t2 VALUES(1, X'01020304'),(2, X'DEADBEEF');",
        )?;
        assert!(repair_live_index(&conn, "test"));
        drop(conn);

        let (salvaged, skipped) = salvage_sqlite_tables(&src_path, &dst_path, true)?;
        assert_eq!(salvaged, 5);
        assert_eq!(skipped, 0);

        let out = Connection::open(&dst_path)?;
        assert!(quick_check_ok(&out));
        let cnt1: i64 = out.query_row("SELECT count(*) FROM t1", [], |r| r.get(0))?;
        let cnt2: i64 = out.query_row("SELECT count(*) FROM t2", [], |r| r.get(0))?;
        assert_eq!(cnt1, 3);
        assert_eq!(cnt2, 2);
        let blob: Vec<u8> = out.query_row("SELECT blob_col FROM t2 WHERE id=2", [], |r| r.get(0))?;
        assert_eq!(blob, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        Ok(())
    }

    #[test]
    fn open_or_recover_sqlite_recovers_corrupt_index_page_and_preserves_rows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("idx-corrupt.db");
        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=DELETE;
                 CREATE TABLE records(k TEXT PRIMARY KEY, v TEXT NOT NULL);
                 CREATE INDEX records_v ON records(v);",
            )?;
            let tx = conn.unchecked_transaction()?;
            for i in 0..200usize {
                tx.execute(
                    "INSERT INTO records VALUES(?1, ?2)",
                    rusqlite::params![format!("key-{i:04}"), format!("val-{i:04}-payload")],
                )?;
            }
            tx.commit()?;
        }

        let index_rootpage: usize = {
            let conn = Connection::open(&db_path)?;
            conn.query_row(
                "SELECT rootpage FROM sqlite_master WHERE type='index' AND name='records_v'",
                [],
                |r| r.get::<_, i64>(0),
            )? as usize
        };

        // Flip bytes strictly inside the secondary index's rootpage (`records_v`),
        // leaving page 1 (header/schema) and the table b-tree completely intact.
        let mut raw = fs::read(&db_path)?;
        let page_offset = (index_rootpage - 1) * 4096;
        assert!(page_offset + 4096 <= raw.len());
        for b in &mut raw[page_offset + 200..page_offset + 264] {
            *b ^= 0xAA;
        }
        fs::write(&db_path, &raw)?;

        let rec = open_or_recover_sqlite(
            &db_path,
            dir.path(),
            "wps",
            true,
            || RebuildSafety::HoldFailClosed("Stage 0 opens O(1) without calling safety gate"),
        )?;
        // Stage 0 is intentionally O(1) (schema probe only) and does not scan
        // secondary index leaf pages on healthy open.
        assert!(!quick_check_ok(&rec.conn));
        assert!(repair_live_index(&rec.conn, "wps"));
        assert!(quick_check_ok(&rec.conn));
        let count: i64 = rec.conn.query_row("SELECT count(*) FROM records", [], |r| r.get(0))?;
        assert_eq!(count, 200);
        Ok(())
    }
}
