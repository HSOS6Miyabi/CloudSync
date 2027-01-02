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
//! - **Stage 1**: Copy the database and its sidecars into quarantine and read
//!   the copy back; without that copy nothing further runs. Then clean a stale
//!   SHM, reopen and quick check.
//! - **Stage 2**: Attempt REINDEX and quick check. Structurally damaged index
//!   pages may make REINDEX itself fail with SQLITE_CORRUPT, even when table
//!   rows remain readable; this is not a guaranteed repair. Expression indexes
//!   need owner-specific pure UDFs registered before REINDEX; the current
//!   generic connection does not provide that registration.
//! - **Stage 3**: Attempt row salvage into a new database. It replaces the
//!   original only if every row of every table was read. A missing journal row
//!   looks like finished work (a repeated create, a lost delete hold), so a
//!   partial salvage is an error and the original stays in place.
//! - **Stage 4**: Only when the schema itself cannot be read: for a caller
//!   admitted by its gate, attempt a fresh connection.
//!   This helper does not itself restore the application's LKG binding or
//!   enforce a non-deleting synchronization pass; the caller owns those steps.

use crate::sync_protocol;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{config::DbConfig, Connection, ErrorCode, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LKG_META_FILE: &str = "last-known-good-meta.json";
const MAX_LKG_META_BYTES: u64 = 256 * 1024;
const MAX_QUARANTINE_DIRS: usize = 5;
const QUARANTINE_PREFIX: &str = "corrupt-quarantine-";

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

/// Whether the last-known-good record says, or can no longer rule out, that
/// this workspace held encrypted files.
#[doc(hidden)] pub fn lkg_encryption_evidence(state_dir: &Path) -> bool {
    match load_lkg_meta(state_dir) {
        Some(meta) => meta.has_encrypted_files,
        None => !matches!(fs::symlink_metadata(state_dir.join(LKG_META_FILE)),
            Err(e) if e.kind() == ErrorKind::NotFound),
    }
}

/// Apply standard performance & safety PRAGMAs.
///
/// Each process must stay within a fixed memory budget at a million files, so
/// temporary tables spill to disk and the file is not mapped into memory.
pub fn apply_standard_pragmas(conn: &Connection, keep_full_sync: bool) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(10))?;
    let sync_mode = if keep_full_sync { "FULL" } else { "NORMAL" };
    conn.execute_batch(&format!(
        "PRAGMA trusted_schema=OFF;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous={sync_mode};
         PRAGMA temp_store=FILE;
         PRAGMA cache_size=-32768;
         PRAGMA wal_autocheckpoint=2000;"
    ))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Open an existing database read-only without adding files beside it.
///
/// For a WAL-mode database SQLite creates an empty `-wal` and `-shm`, and on
/// POSIX a read-only connection cannot remove them. Other startup checks take a
/// WAL as unfinished work. Without a `-wal` every commit is in the main file, so
/// `immutable` can read it. It also ignores locks and hot journals, which is why
/// a rollback-mode database, or one with a `-wal`, is opened normally.
pub(crate) fn open_read_only(path: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let no_wal = matches!(fs::symlink_metadata(with_suffix(path, "-wal")),
        Err(e) if e.kind() == ErrorKind::NotFound);
    // Header byte 19 is the file format read version; 2 means WAL. With a `-wal`
    // this process may have the database open, and on POSIX closing the file here
    // would drop the locks of that connection.
    let mut header = [0u8; 20];
    let mut wal_mode = || File::open(path).and_then(|mut f| f.read_exact(&mut header)).is_ok() && header[19] == 2;
    if !(no_wal && wal_mode()) {
        return Connection::open_with_flags(path, flags);
    }
    Connection::open_with_flags(immutable_sqlite_uri(path), flags | OpenFlags::SQLITE_OPEN_URI)
}
fn immutable_sqlite_uri(path:&Path)->String{
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() {uri.push(byte as char);}
        else {uri.push_str(&format!("%{byte:02X}"));}
    }
    uri.push_str("?immutable=1");uri
}
/// Read one existing derived index snapshot without schema changes, recovery,
/// WAL/SHM creation or a new writer. The actual workspace owner remains held.
/// Unlike the general LKG reader, this observation rejects all sidecar or
/// unknown file evidence, never falls back to a stale checkpoint.
#[doc(hidden)]
pub fn inspect_checkpointed_owned_index<T>(w:&crate::model::Workspace,leaf:&str,read:impl FnOnce(&Connection)->Result<T>)->Result<T>{
    #[cfg(not(windows))]
    {let _=(w,leaf,read);bail!("noncreating derived-index physical-name lease unavailable")}
    #[cfg(windows)]
    {
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
        w.require_exclusive_owner()?;w.verify()?;
        ensure!(!leaf.is_empty()&&leaf.ends_with(".db")&&leaf.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))&&leaf!="state.db",
            "derived index leaf unqualified");
        let parent=crate::model::ordinary_directory_lease(&w.state)?;
        let parent_id=crate::model::ordinary_directory_full_identity_handle(&parent)?;
        let path=w.state.join(leaf);
        let absent_sidecars=||->Result<()>{
            for suffix in ["-journal","-wal","-shm"]{
                match fs::symlink_metadata(with_suffix(&path,suffix)){
                    Err(e) if e.kind()==ErrorKind::NotFound=>{},Ok(_)=>bail!("derived index sidecar retained; observation HOLD"),Err(e)=>return Err(e.into())
                }
            }Ok(())
        };
        let open=||->Result<File>{
            let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
            let m=f.metadata()?;
            ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"derived index not ordinary resident");
            Ok(f)
        };
        // Only the tiny internal DB is pinned against writer/deletion; no
        // user payload handle or ordinary healthy sync pass is affected.
        let mut file=open()?;
        let id=crate::managed_local_security::full_file_identity_handle(&file)?;
        let before=file.metadata()?;
        absent_sidecars()?;
        let mut header=[0u8;100];file.read_exact(&mut header)?;
        ensure!(&header[..16]==b"SQLite format 3\0"&&matches!((header[18],header[19]),(1,1)|(2,2)),"derived index header unavailable");
        let db=Connection::open_with_flags(immutable_sqlite_uri(&path),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        ensure!(db.is_readonly(rusqlite::DatabaseName::Main)?,"derived index not readonly");
        db.pragma_update(None,"query_only",true)?;db.pragma_update(None,"trusted_schema",false)?;
        let result=read(&db)?;drop(db);
        absent_sidecars()?;
        let after=open()?;let meta=after.metadata()?;
        ensure!(crate::managed_local_security::full_file_identity_handle(&after)?==id&&meta.len()==before.len()
            &&meta.last_write_time()==before.last_write_time(),"derived index changed during observation");
        ensure!(crate::model::ordinary_directory_full_identity_handle(&parent)?==parent_id,"derived index parent changed");
        w.verify()?;Ok(result)
    }
}

fn same_bytes(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut left, mut right) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
    loop {
        let n = a.read(&mut left)?;
        if n == 0 {
            return Ok(b.read(&mut right)? == 0);
        }
        match b.read_exact(&mut right[..n]) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(false),
            read => read?,
        }
        if left[..n] != right[..n] {
            return Ok(false);
        }
    }
}

fn copy_verified(from: &Path, to: &Path) -> Result<()> {
    fs::copy(from, to)?;
    fs::OpenOptions::new().write(true).open(to)?.sync_all()?;
    ensure!(same_bytes(from, to)?, "quarantine copy differs from its source");
    Ok(())
}

/// Existing quarantines, oldest first. Other names were not made here.
fn quarantines(state_dir: &Path) -> Vec<(u64, u32, PathBuf)> {
    let mut dirs: Vec<_> = fs::read_dir(state_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let tag = name.to_str()?.strip_prefix(QUARANTINE_PREFIX)?;
            let (secs, n) = tag.split_once('-').unwrap_or((tag, "0"));
            Some((secs.parse().ok()?, n.parse().ok()?, e.path()))
        })
        .collect();
    dirs.sort();
    dirs
}

/// Copy a corrupt file (and a database's `-wal`/`-journal`/`-shm`) into a new
/// `<state_dir>/corrupt-quarantine-<secs>[-<n>]/` and return the copy's path.
/// `Ok` means that every existing file was copied, synced and read back.
///
/// A file that stays held is quarantined again on every start, so an identical
/// earlier copy is reused. Otherwise retries would push older evidence out.
pub fn quarantine_file(state_dir: &Path, path: &Path, include_sqlite_sidecars: bool) -> Result<PathBuf> {
    let name = path.file_name().context("quarantine source has no file name")?;
    let suffixes: &[&str] = if include_sqlite_sidecars { &["", "-wal", "-journal", "-shm"] } else { &[""] };
    let mut present = Vec::new();
    for &suffix in suffixes {
        match fs::symlink_metadata(with_suffix(path, suffix)) {
            Ok(_) => present.push(suffix),
            Err(e) if e.kind() == ErrorKind::NotFound && !suffix.is_empty() => {}
            Err(e) => return Err(e).context("check file for quarantine"),
        }
    }
    // SQLite rebuilds the SHM from the WAL, so it does not distinguish copies.
    let identical = |copy: &Path| {
        suffixes.iter().filter(|s| **s != "-shm").all(|suffix| {
            let (a, b) = (with_suffix(path, suffix), with_suffix(copy, suffix));
            if present.contains(suffix) { same_bytes(&a, &b).unwrap_or(false) } else { !b.exists() }
        })
    };
    let earlier = quarantines(state_dir).into_iter().rev().map(|(_, _, dir)| dir.join(name));
    if let Some(copy) = earlier.into_iter().find(|copy| identical(copy)) {
        return Ok(copy);
    }

    fs::create_dir_all(state_dir)?;
    let secs = unix_secs();
    let mut n = 0u32;
    let dir = loop {
        let tag = if n == 0 { secs.to_string() } else { format!("{secs}-{n}") };
        let dir = state_dir.join(format!("{QUARANTINE_PREFIX}{tag}"));
        match fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e).context("create quarantine directory"),
        }
    };
    let copy = dir.join(name);
    let copied = present
        .iter()
        .try_for_each(|suffix| copy_verified(&with_suffix(path, suffix), &with_suffix(&copy, suffix)))
        .and_then(|()| crate::model::sync_dir(&dir))
        .and_then(|()| crate::model::sync_dir(state_dir));
    if let Err(e) = copied {
        let _ = fs::remove_dir_all(&dir);
        return Err(e.context("copy file into quarantine"));
    }
    // The clock may have gone back, so the new copy is excluded by path.
    let old: Vec<_> = quarantines(state_dir).into_iter().map(|q| q.2).filter(|d| *d != dir).collect();
    for stale in &old[..old.len().saturating_sub(MAX_QUARANTINE_DIRS - 1)] {
        let _ = fs::remove_dir_all(stale);
    }
    Ok(copy)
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

fn full_integrity_ok(conn: &Connection) -> bool {
    conn.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))
        .is_ok_and(|s| s.eq_ignore_ascii_case("ok"))
}

fn probe_schema_o1(conn: &Connection) -> rusqlite::Result<()> {
    let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok(())
}

/// Remove a stale/corrupt `-shm` file only when `-wal` is absent or empty.
pub fn cleanup_orphan_shm(db_path: &Path) -> bool {
    let wal = with_suffix(db_path, "-wal");
    let shm = with_suffix(db_path, "-shm");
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

/// Rebuild gate shared by the workspace indexes. A corrupt index cannot say
/// which files in `work` (`<root>/.cloudsync-work`) it still owned, so anything
/// besides the instance lock and the internal index itself is a hold, and so is
/// a directory that cannot be listed. On Windows the folder's own `desktop.ini`
/// is allowed too, but only if it is exactly the file CloudSync generates.
#[doc(hidden)] pub fn staged_work_safety(work: &Path, state_dir: &Path) -> RebuildSafety {
    let staged = match fs::read_dir(work) {
        Ok(mut entries) => entries.any(|entry| {
            !entry.is_ok_and(|e| {
                e.file_name() == "instance.lock" || e.path() == state_dir || is_generated_folder_icon(work, &e.file_name())
            })
        }),
        Err(e) => e.kind() != ErrorKind::NotFound,
    };
    if staged {
        RebuildSafety::HoldFailClosed("staged files remain in .cloudsync-work, or it cannot be read")
    } else {
        RebuildSafety::SafeNonDeletingRebuild
    }
}

#[cfg(windows)]
fn is_generated_folder_icon(work: &Path, name: &std::ffi::OsStr) -> bool {
    name == "desktop.ini" && crate::model::verify_owned_work_ini(work).unwrap_or(false)
}
#[cfg(not(windows))]
fn is_generated_folder_icon(_: &Path, _: &std::ffi::OsStr) -> bool {
    false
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

/// Copy every readable row into a new database. The second count is a lower
/// bound of what is missing: one per bad row or schema entry, and one per table
/// that could not be read to its end. `None` means that the schema is corrupt
/// before its first table, so nothing can be found to copy.
fn salvage_sqlite_tables(src_path: &Path, dst_path: &Path, keep_full_sync: bool) -> Result<Option<(usize, usize)>> {
    let src = open_read_only(src_path)?;
    let _ = src.busy_timeout(Duration::from_secs(3));
    let _ = src.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA writable_schema=ON;");

    let mut salvaged = 0usize;
    let mut lost = 0usize;
    let mut tables: Vec<(String, String)> = Vec::new();
    let mut indexes: Vec<String> = Vec::new();
    {
        let mut stmt = match src.prepare(
            "SELECT type, name, sql FROM sqlite_master WHERE name IS NULL OR name NOT LIKE 'sqlite_%'",
        ) {
            Err(e) if is_sqlite_corruption(&e) => return Ok(None),
            stmt => stmt?,
        };
        let mut rows = stmt.query([])?;
        loop {
            let row = match rows.next() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(e) if tables.is_empty() && is_sqlite_corruption(&e) => return Ok(None),
                Err(_) => {
                    lost += 1;
                    break;
                }
            };
            match (row.get::<_, String>(0).as_deref(), row.get(1), row.get(2)) {
                (Ok("table"), Ok(name), Ok(ddl)) => tables.push((name, ddl)),
                (Ok("index"), _, Ok(ddl)) => indexes.push(ddl),
                // These hold no rows, and their owner recreates them on open.
                (Ok("index" | "trigger" | "view"), ..) => {}
                _ => lost += 1,
            }
        }
    }
    if tables.is_empty() {
        bail!("no readable tables in corrupt SQLite database");
    }

    if dst_path.exists() {
        let _ = fs::remove_file(dst_path);
    }
    let dst = Connection::open(dst_path)?;
    apply_standard_pragmas(&dst, keep_full_sync)?;
    // Tables are copied in schema order, which may put a child before its parent.
    dst.execute_batch("PRAGMA foreign_keys=OFF;")?;

    for (name, ddl) in &tables {
        let escaped = name.replace('"', "\"\"");
        let cols: Vec<String> = src
            .prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
            .and_then(|mut info| {
                let names = info.query_map([], |r| r.get(1))?.collect();
                names
            })
            .unwrap_or_default();
        if cols.is_empty() || dst.execute_batch(ddl).is_err() {
            lost += 1;
            continue;
        }
        let col_list = cols
            .iter()
            .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        let Ok(mut select) = src.prepare(&format!("SELECT {col_list} FROM \"{escaped}\"")) else {
            lost += 1;
            continue;
        };
        let Ok(mut rows) = select.query([]) else {
            lost += 1;
            continue;
        };
        let placeholders = vec!["?"; cols.len()].join(",");
        let tx = dst.unchecked_transaction()?;
        // Not OR IGNORE: a row refused by a constraint is missing, not salvaged.
        let mut insert = tx.prepare(&format!(
            "INSERT INTO \"{escaped}\" ({col_list}) VALUES ({placeholders})"
        ))?;
        loop {
            let row = match rows.next() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(_) => {
                    lost += 1;
                    break;
                }
            };
            let values: rusqlite::Result<Vec<_>> =
                (0..cols.len()).map(|i| row.get_ref(i).and_then(owned_salvage_value)).collect();
            match values.map(|v| insert.execute(rusqlite::params_from_iter(v))) {
                Ok(Ok(_)) => salvaged += 1,
                Ok(Err(e)) if e.sqlite_error_code() != Some(ErrorCode::ConstraintViolation) => {
                    return Err(e.into());
                }
                _ => lost += 1,
            }
        }
        drop(insert);
        tx.commit()?;
    }

    // An index that needs an application function fails here; its owner creates
    // it again on open.
    for ddl in &indexes {
        let _ = dst.execute_batch(ddl);
    }

    if !quick_check_ok(&dst) {
        bail!("salvaged SQLite database failed quick_check");
    }
    Ok(Some((salvaged, lost)))
}

fn try_open_stage0(db_path: &Path, keep_full_sync: bool, allow_create:bool) -> rusqlite::Result<Connection> {
    // A failed probe must not checkpoint on close: the WAL of a corrupt
    // database would be merged and deleted before the gate and the backup.
    // Without a WAL, closing normally removes the empty one this probe makes.
    let has_wal = fs::metadata(with_suffix(db_path, "-wal")).is_ok_and(|m| m.len() > 0);
    let conn = if allow_create{Connection::open(db_path)?}else{
        Connection::open_with_flags(db_path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_NOFOLLOW)?
    };
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, has_wal)?;
    apply_standard_pragmas(&conn, keep_full_sync)?;
    probe_schema_o1(&conn)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
    Ok(conn)
}

/// Put `new` (or nothing) in place of the corrupt database. `backup` is its
/// verified copy. SQLite would replay an old WAL or journal into the new file,
/// so they go first, and come back if the replacement then fails.
fn replace_database(db_path: &Path, new: Option<&Path>, backup: &Path) -> Result<()> {
    let remove = |path: &Path| match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let replaced = ["-shm", "-journal", "-wal"]
        .iter()
        .try_for_each(|suffix| remove(&with_suffix(db_path, suffix)))
        .and_then(|()| match new {
            Some(new) => fs::rename(new, db_path),
            None => remove(db_path),
        });
    if let Err(e) = replaced {
        for suffix in ["-wal", "-journal"] {
            let original = with_suffix(db_path, suffix);
            if !original.exists() {
                let _ = fs::copy(with_suffix(backup, suffix), original);
            }
        }
        return Err(e).context("replace corrupt SQLite database; original kept");
    }
    if let Some(parent) = db_path.parent() {
        crate::model::sync_dir(parent)?;
    }
    Ok(())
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
    recover_sqlite_mode(db_path,state_dir,backend,keep_full_sync,true,safety_gate)
}
/// Existing registered index: no CREATE and no Stage 4 empty rebuild, even
/// if the main name disappears between checks. Qualified backup, SHM cleanup,
/// REINDEX and complete row salvage are still the same recovery ladder.
pub fn open_existing_sqlite_strict<G>(
    db_path:&Path,state_dir:&Path,backend:&str,keep_full_sync:bool,safety_gate:G,
)->Result<RecoveredDb> where G:FnOnce()->RebuildSafety{
    recover_sqlite_mode(db_path,state_dir,backend,keep_full_sync,false,safety_gate)
}
fn recover_sqlite_mode<G>(
    db_path:&Path,state_dir:&Path,backend:&str,keep_full_sync:bool,allow_create:bool,safety_gate:G,
)->Result<RecoveredDb> where G:FnOnce()->RebuildSafety{
    // Stage 0: schema reachability, no full-DB scan or secondary-index proof.
    let first_err = match try_open_stage0(db_path, keep_full_sync,allow_create) {
        Ok(conn) => {
            return Ok(RecoveredDb {
                conn,
                recovery_action: None,
                rebuilt_from_scratch: false,
                salvaged_rows: 0,
            });
        }
        Err(e) => e,
    };
    if !is_sqlite_corruption(&first_err) {
        return Err(first_err.into());
    }

    // Pending-data HOLD must precede even Stage 1: do not clear sidecars or
    // change indexes before the caller's decision.
    if let RebuildSafety::HoldFailClosed(reason) = safety_gate() {
        bail!("SQLite database is corrupted and cannot be safely rebuilt: {reason} ({first_err})");
    }

    // Stage 1: everything below can change the original, so a complete copy
    // comes first. Then clear an orphan/corrupt -shm and retry.
    let backup = quarantine_file(state_dir, db_path, true)
        .with_context(|| format!("SQLite database is corrupted and could not be backed up; original kept ({first_err})"))?;
    let _ = cleanup_orphan_shm(db_path);
    if let Ok(conn) = try_open_stage0(db_path, keep_full_sync,allow_create) {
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
            });
        }
        // Stage 2: try REINDEX. Verify with full integrity_check(1) since
        // quick_check skips secondary index cross-checks. It cannot guarantee
        // recovery of structurally damaged index pages, and failure does not
        // prove table rows are lost.
        if conn.execute_batch("REINDEX;").is_ok() && full_integrity_ok(&conn) {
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
            });
        }
    }

    // Stage 3: table-level row salvage into a brand-new SQLite database.
    let salvage_path = state_dir.join(format!(".salvage-{}-{}.db", backend, unix_secs()));
    let salvage = salvage_sqlite_tables(db_path, &salvage_path, keep_full_sync);
    let replaced = match salvage {
        Ok(Some((rows, 0))) => {
            replace_database(db_path, Some(&salvage_path), &backup).map(|()| Some(rows))
        }
        Ok(Some((rows, lost))) => {
            sync_protocol::emit_auto_repair(
                "sqlite-recovery",
                "row-salvage",
                false,
                &format!("{backend}: salvaged={rows} lost>={lost}, original kept"),
            );
            Err(anyhow!(
                "SQLite database is corrupted and at least {lost} rows or tables are unreadable \
                 ({rows} rows readable); original kept ({first_err})"
            ))
        }
        // Stage 4: there is nothing to salvage, and the gate admitted a
        // non-deleting rebuild.
        Ok(None) if allow_create => replace_database(db_path, None, &backup).map(|()| None),
        Ok(None) => Err(anyhow!("registered SQLite authority has no qualified recoverable rows; original and backup retained ({first_err})")),
        Err(e) => Err(anyhow!(
            "SQLite database is corrupted and could not be salvaged; original kept: {e:#} ({first_err})"
        )),
    };
    let rows = match replaced {
        Ok(rows) => rows,
        Err(e) => {
            let _ = fs::remove_file(&salvage_path);
            return Err(e);
        }
    };
    let conn = try_open_stage0(db_path, keep_full_sync,allow_create)
        .with_context(|| format!("open replaced SQLite db {}", db_path.display()))?;
    let (action, detail) = match rows {
        Some(rows) => ("row-salvage", format!("salvaged={rows}")),
        None => ("safe-non-deleting-rebuild", "rebuilt clean index after quarantine".to_owned()),
    };
    sync_protocol::emit_auto_repair("sqlite-recovery", action, true, &format!("{backend}: {detail}"));
    Ok(RecoveredDb {
        conn,
        recovery_action: Some(action),
        rebuilt_from_scratch: rows.is_none(),
        salvaged_rows: rows.unwrap_or(0),
    })
}

/// Attempt REINDEX on an already-opened database after a later query failure.
/// The caller must qualify the failure, connection callbacks and mutation
/// admission; this helper neither checks the caller gate nor backs up data.
/// A structurally corrupt index can reject REINDEX itself. Quick check does
/// not establish index/table semantic consistency or application binding.
pub fn repair_live_index(conn: &Connection, backend: &str) -> bool {
    if conn.execute_batch("REINDEX;").is_ok() && full_integrity_ok(conn) {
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

/// Make the schema probe report corruption while other objects stay readable:
/// the stored definition of `name` no longer parses.
#[cfg(any(test,feature="test-fixtures"))]
#[doc(hidden)] pub fn break_schema_entry(path: &Path, name: &str) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    let changed = conn
        .execute("UPDATE sqlite_master SET sql='CREATE broken(' WHERE name=?1", [name])
        .unwrap();
    assert_eq!(changed, 1, "no schema entry {name}");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_existing_sqlite_no_create_and_normal_wal_reopen()->Result<()>{
        // No link anywhere in the path is allowed, and macOS has one before its temporary folder.
        let d=tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;let p=d.path().join("registered.db");
        assert!(open_existing_sqlite_strict(&p,d.path(),"fixture",true,||RebuildSafety::SafeNonDeletingRebuild).is_err());
        assert!(!p.exists());
        let c=Connection::open(&p)?;
        apply_standard_pragmas(&c,true)?;
        c.execute_batch("CREATE TABLE current(value TEXT); INSERT INTO current VALUES('kept');")?;
        let r=open_existing_sqlite_strict(&p,d.path(),"fixture",true,||RebuildSafety::SafeNonDeletingRebuild)?;
        assert_eq!(r.conn.query_row("SELECT value FROM current",[],|r|r.get::<_,String>(0))?,"kept");
        assert!(!r.rebuilt_from_scratch);drop(r);drop(c);Ok(())
    }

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

        let (salvaged, skipped) = salvage_sqlite_tables(&src_path, &dst_path, true)?.unwrap();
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
    fn semantic_stale_expression_index_reindex_restores_exact_rows() -> Result<()> {
        use rusqlite::functions::FunctionFlags;

        fn register_fixture_expression(conn: &Connection, prefix: &'static str) -> Result<()> {
            conn.create_scalar_function(
                "fixture_expr",
                1,
                FunctionFlags::SQLITE_UTF8
                    | FunctionFlags::SQLITE_DETERMINISTIC
                    | FunctionFlags::SQLITE_INNOCUOUS,
                move |ctx| Ok(format!("{prefix}{}", ctx.get::<String>(0)?)),
            )?;
            Ok(())
        }

        fn full_integrity(conn: &Connection) -> Result<Vec<String>> {
            let mut stmt = conn.prepare("PRAGMA integrity_check")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        }

        type Rows = Vec<(String, String)>;
        fn table_rows(conn: &Connection) -> Result<Rows> {
            let mut stmt = conn.prepare("SELECT k,v FROM records NOT INDEXED ORDER BY k")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        }

        fn lookup(conn: &Connection, indexed: bool, term: &str) -> Result<Rows> {
            let sql = if indexed {
                "SELECT k,v FROM records INDEXED BY records_expr WHERE fixture_expr(v)=?1 ORDER BY k"
            } else {
                "SELECT k,v FROM records NOT INDEXED WHERE fixture_expr(v)=?1 ORDER BY k"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([term], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        }

        fn assert_repaired(conn: &Connection, expected: &Rows) -> Result<()> {
            assert_eq!(full_integrity(conn)?, vec!["ok".to_owned()]);
            assert_eq!(&table_rows(conn)?, expected);
            for row in expected {
                let term = format!("v2:{}", row.1);
                let scanned = lookup(conn, false, &term)?;
                assert_eq!(scanned, vec![row.clone()]);
                assert_eq!(lookup(conn, true, &term)?, scanned);
            }
            Ok(())
        }

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("semantic-stale.db");
        let expected: Rows = (0..200)
            .map(|i| (format!("key-{i:04}"), format!("val-{i:04}")))
            .collect();
        {
            let conn = Connection::open(&path)?;
            register_fixture_expression(&conn, "v1:")?;
            apply_standard_pragmas(&conn, true)?;
            conn.execute_batch(
                "CREATE TABLE records(k TEXT PRIMARY KEY, v TEXT NOT NULL);
                 CREATE INDEX records_expr ON records(fixture_expr(v));",
            )?;
            let tx = conn.unchecked_transaction()?;
            for (k, v) in &expected {
                tx.execute("INSERT INTO records VALUES(?1, ?2)", rusqlite::params![k, v])?;
            }
            tx.commit()?;
            assert_eq!(full_integrity(&conn)?, vec!["ok".to_owned()]);
            assert_eq!(table_rows(&conn)?, expected);
            let term = format!("v1:{}", expected[0].1);
            assert_eq!(lookup(&conn, true, &term)?, vec![expected[0].clone()]);
        }
        {
            // The fixture changes only a deterministic expression implementation;
            // its index pages are structurally intact but semantically stale.
            let conn = Connection::open(&path)?;
            register_fixture_expression(&conn, "v2:")?;
            apply_standard_pragmas(&conn, true)?;
            let before = full_integrity(&conn)?;
            assert!(before.iter().any(|s| !s.eq_ignore_ascii_case("ok")),
                "fixture must establish semantic index inconsistency: {before:?}");
            assert_eq!(table_rows(&conn)?, expected);
            let term = format!("v2:{}", expected[0].1);
            let scanned = lookup(&conn, false, &term)?;
            assert_eq!(scanned, vec![expected[0].clone()]);
            assert_ne!(lookup(&conn, true, &term)?, scanned,
                "fixture must establish an observable stale index lookup");
            assert!(repair_live_index(&conn, "test-semantic-stale"));
            assert_repaired(&conn, &expected)?;
        }
        let reopened = Connection::open(&path)?;
        register_fixture_expression(&reopened, "v2:")?;
        apply_standard_pragmas(&reopened, true)?;
        assert_repaired(&reopened, &expected)?;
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

        // Corrupt the secondary index's active B-tree header and cell region
        // (SQLite packs B-tree cells downward from the end of the page), leaving
        // page 1 (schema) and the table b-tree completely intact.
        let mut raw = fs::read(&db_path)?;
        let page_offset = (index_rootpage - 1) * 4096;
        assert!(page_offset + 4096 <= raw.len());
        for b in &mut raw[page_offset..page_offset + 8] {
            *b ^= 0xFF;
        }
        for b in &mut raw[page_offset + 4000..page_offset + 4096] {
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
        // secondary index pages on healthy open; full integrity_check detects it.
        assert!(!full_integrity_ok(&rec.conn));
        // Physical B-tree corruption cannot be falsely reported as fixed by REINDEX.
        assert!(!repair_live_index(&rec.conn, "wps"));
        // The intact table rows remain readable.
        let table_count: i64 =
            rec.conn
                .query_row("SELECT count(*) FROM records NOT INDEXED", [], |r| r.get(0))?;
        assert_eq!(table_count, 200);
        drop(rec);

        // Stage 3 salvages all 200 rows into a fresh DB with intact rebuilt indexes.
        let salvaged_path = dir.path().join("salvaged-from-corrupt-idx.db");
        let (salvaged, skipped) = salvage_sqlite_tables(&db_path, &salvaged_path, true)?.unwrap();
        assert_eq!(salvaged, 200);
        assert_eq!(skipped, 0);
        let clean = Connection::open(&salvaged_path)?;
        assert!(full_integrity_ok(&clean));
        let found: String = clean.query_row(
            "SELECT k FROM records INDEXED BY records_v WHERE v='val-0042-payload'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(found, "key-0042");
        Ok(())
    }

    /// A baseline plus the journal row that stops a create from being repeated.
    fn journal_db(dir: &Path) -> Result<PathBuf> {
        let path = dir.join("journal.db");
        Connection::open(&path)?.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE baseline(path TEXT PRIMARY KEY, id TEXT NOT NULL);
             CREATE INDEX baseline_id ON baseline(id);
             CREATE TABLE creates(path TEXT PRIMARY KEY, id TEXT NOT NULL);
             INSERT INTO baseline VALUES('a','1'),('b','2');
             INSERT INTO creates VALUES('c','3');",
        )?;
        Ok(path)
    }

    fn recover(db: &Path, state: &Path) -> Result<RecoveredDb> {
        open_or_recover_sqlite(db, state, "test", true, || RebuildSafety::SafeNonDeletingRebuild)
    }

    #[test]
    fn partial_salvage_is_refused_and_keeps_the_original() -> Result<()> {
        for damage in ["unreadable journal table", "undecodable journal row"] {
            let dir = tempfile::tempdir()?;
            let path = journal_db(dir.path())?;
            if damage == "unreadable journal table" {
                break_schema_entry(&path, "creates");
            } else {
                Connection::open(&path)?
                    .execute("UPDATE creates SET id=CAST(X'FF' AS TEXT)", [])?;
                break_schema_entry(&path, "baseline_id");
            }
            let original = fs::read(&path)?;
            // Every restart meets the same file. It must stay held, and the
            // retries must not fill the quarantine with copies of it. An empty
            // WAL left behind would look like unfinished work to other checks.
            for start in 0..MAX_QUARANTINE_DIRS + 2 {
                let err = recover(&path, dir.path()).err();
                let err = err.unwrap_or_else(|| panic!("{damage}: start {start} lost the journal row"));
                assert!(format!("{err:#}").contains("original kept"), "{damage}: {err:#}");
                assert_eq!(fs::read(&path)?, original, "{damage}: start {start} changed the original");
                assert!(!with_suffix(&path, "-wal").exists(), "{damage}: start {start} left a WAL");
            }
            let copies = quarantines(dir.path());
            assert_eq!(copies.len(), 1, "{damage}: {copies:?}");
            assert_eq!(fs::read(copies[0].2.join("journal.db"))?, original);
        }
        Ok(())
    }

    #[test]
    fn complete_salvage_replaces_the_database_after_a_backup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = journal_db(dir.path())?;
        break_schema_entry(&path, "baseline_id");
        let original = fs::read(&path)?;
        let rec = recover(&path, dir.path())?;
        assert_eq!((rec.recovery_action, rec.salvaged_rows), (Some("row-salvage"), 3));
        let rows: i64 = rec.conn.query_row(
            "SELECT (SELECT count(*) FROM baseline)+(SELECT count(*) FROM creates)", [], |r| r.get(0))?;
        assert_eq!(rows, 3);
        assert_eq!(fs::read(quarantines(dir.path())[0].2.join("journal.db"))?, original);
        Ok(())
    }

    #[test]
    fn held_database_keeps_its_wal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = journal_db(dir.path())?;
        // Crash with committed rows that only the WAL has.
        let writer = Connection::open(&path)?;
        writer.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        writer.execute_batch(
            "INSERT INTO creates VALUES('d','4');
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql='CREATE broken(' WHERE name='creates';",
        )?;
        drop(writer);
        let wal = with_suffix(&path, "-wal");
        let before = (fs::read(&path)?, fs::read(&wal)?);
        assert!(!before.1.is_empty());
        for gate in [RebuildSafety::HoldFailClosed("pending"), RebuildSafety::SafeNonDeletingRebuild] {
            assert!(open_or_recover_sqlite(&path, dir.path(), "test", true, || gate).is_err());
            assert!((fs::read(&path)?, fs::read(&wal)?) == before, "held database changed");
        }
        Ok(())
    }

    #[test]
    fn failed_replacement_puts_the_wal_back() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("x.db");
        // A directory with content can be neither removed as a file nor replaced.
        fs::create_dir(&path)?;
        fs::write(path.join("kept"), b"x")?;
        let (new, backup) = (dir.path().join("new.db"), dir.path().join("backup.db"));
        fs::write(&new, b"new")?;
        fs::write(with_suffix(&backup, "-wal"), b"wal")?;
        for replacement in [Some(new.as_path()), None] {
            fs::write(with_suffix(&path, "-wal"), b"wal")?;
            assert!(replace_database(&path, replacement, &backup).is_err());
            assert_eq!(fs::read(with_suffix(&path, "-wal"))?, b"wal");
            assert!(path.join("kept").exists());
        }
        Ok(())
    }

    #[test]
    fn recovery_stops_when_the_backup_cannot_be_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blocked = dir.path().join("state");
        fs::write(&blocked, b"a file, not a state directory")?;
        let smashed = dir.path().join("smashed.db");
        fs::write(&smashed, vec![0xDE; 8192])?;
        let damaged = journal_db(dir.path())?;
        break_schema_entry(&damaged, "baseline_id");
        for path in [smashed, damaged] {
            let original = fs::read(&path)?;
            assert!(recover(&path, &blocked).is_err(), "{}", path.display());
            assert_eq!(fs::read(&path)?, original, "{}", path.display());
        }
        Ok(())
    }

    #[test]
    fn quarantine_fails_unless_every_existing_sidecar_is_copied() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("x.db");
        fs::write(&path, b"db")?;
        fs::write(dir.path().join("x.db-wal"), b"wal")?;
        let copy = quarantine_file(dir.path(), &path, true).unwrap();
        assert_eq!(fs::read(copy.with_file_name("x.db-wal"))?, b"wal");

        fs::write(&path, b"db 2")?;
        fs::create_dir(dir.path().join("x.db-journal"))?;
        assert!(quarantine_file(dir.path(), &path, true).is_err());
        assert_eq!(quarantines(dir.path()).len(), 1, "a partial copy must not look like a backup");
        Ok(())
    }

    #[test]
    fn quarantines_in_one_second_do_not_overwrite_each_other() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rules.txt");
        let mut copies = Vec::new();
        for content in ["one", "two", "three", "four"] {
            fs::write(&path, content)?;
            copies.push((quarantine_file(dir.path(), &path, false).unwrap(), content));
        }
        for (copy, content) in copies {
            assert_eq!(fs::read_to_string(&copy)?, content, "{}", copy.display());
        }
        Ok(())
    }

    #[test]
    fn pruning_keeps_the_new_quarantine_and_drops_the_oldest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // The clock was ahead when these were made. Text order would put -10 before -9.
        let old = [9, 10, 11, 12, 13, 14].map(|n| dir.path().join(format!("corrupt-quarantine-99999999999-{n}")));
        for d in &old {
            fs::create_dir(d)?;
        }
        let path = dir.path().join("rules.txt");
        fs::write(&path, b"new")?;
        let copy = quarantine_file(dir.path(), &path, false).unwrap();
        assert_eq!(fs::read(&copy)?, b"new");
        assert_eq!(old.map(|d| d.exists()), [false, false, true, true, true, true]);
        Ok(())
    }
}

#[cfg(all(test, windows))]
#[test]
fn only_the_generated_folder_icon_is_ignored_by_the_staged_work_gate() -> Result<()> {
    let t = tempfile::tempdir()?;
    let root = t.path().join("root");
    fs::create_dir(&root)?;
    let w = crate::model::Workspace::open(&root, &t.path().join("state"))?;
    let safe = || staged_work_safety(&w.work, &w.state) == RebuildSafety::SafeNonDeletingRebuild;
    let icon = w.work.join("desktop.ini");
    ensure!(icon.exists() && safe());
    // The same name with other content, or as a folder, may be staged work.
    fs::remove_file(&icon)?;
    fs::write(&icon, b"staged upload")?;
    ensure!(!safe());
    fs::remove_file(&icon)?;
    fs::create_dir(&icon)?;
    ensure!(!safe());
    Ok(())
}
