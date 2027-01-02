//! Reproducible SQLite index and move/delete garbage cleanup for the
//! three-layer hybrid cross-device policy sync model.
//!
//! Stores:
//! - Layer 1 (`detected_file_preprocessors`): sticky per-file attributes learned
//!   from wire prefixes (`RCLONE\0\0`, `CSCOMP\0\x01`) or listings (chunks, `.clsy`).
//! - Layer 2 (`dir_policy_files`): per-directory `_cloudsync-policy_.txt` payloads
//!   and remote ETag/mtime/size cache. Empty entries are auto-deleted.
//! - Layer 3 (`workspace_meta_sync`): optional workspace-level meta file settings
//!   and payload at a user-chosen writable relative remote path.
//!
//! All runtime upload planning and Explorer badges read strictly from this local
//! SQLite database (zero remote I/O on hot paths). The index contains sufficient
//! structured state to reproduce `_cloudsync-policy_.txt` and the workspace meta
//! file at any time.
use std::collections::BTreeMap;

use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use cloudsync_base::hybrid_policy_sync::{
    normalize_dir_path, resolve_effective_chunk_size, resolve_upload_effective,
    should_adopt_remote, validate_ancestor_name_mode, validate_remote_meta_path,
    ConcurrentPolicyConflictChoice, DescendantNameConflict, DescendantNameConflictChoice,
    DetectedChunkKind, DetectedFilePreprocessors, DirPolicyFileV1, RemotePolicyApplyOutcome,
    WorkspaceMetaSyncFileV1, HYBRID_POLICY_SCHEMA_VERSION,
};
use cloudsync_base::processor_policy::{Compression, Effective, NameMode, Patch};

pub const MODULE: &str = "hybrid_policy_sync";
pub const SCHEMA_VERSION: i64 = HYBRID_POLICY_SCHEMA_VERSION as i64;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct StoredDirPolicyPayload {
    directory_patch: Option<Patch>,
    file_overrides: BTreeMap<String, Patch>,
}

impl StoredDirPolicyPayload {
    fn is_empty(&self) -> bool {
        let dir_empty = self.directory_patch.as_ref().is_none_or(|p| {
            p.content_crypt.is_none()
                && p.name.is_none()
                && p.compress.is_none()
                && p.pack.is_none()
                && p.self_preview.is_none()
        });
        let files_empty = self.file_overrides.values().all(|p| {
            p.content_crypt.is_none()
                && p.name.is_none()
                && p.compress.is_none()
                && p.pack.is_none()
                && p.self_preview.is_none()
        });
        dir_empty && files_empty
    }
}

/// Pending remote mutation produced by a local edit, move, or delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirPolicySyncAction {
    Upsert {
        dir_path: String,
        file: DirPolicyFileV1,
    },
    Delete {
        dir_path: String,
    },
}

/// Resolved local upload plan produced from SQLite without any remote I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedUploadPlan {
    pub effective: Effective,
    pub chunk_size: Option<u64>,
    pub detected_chunk_kind: Option<DetectedChunkKind>,
    pub detected_clsy_suffix: bool,
}

/// Normalized relative file path -> `(dir_path, leaf_name)`.
fn split_rel_file(raw: &str) -> Result<(String, String)> {
    let normalized = validate_remote_meta_path(raw)?;
    Ok(match normalized.rsplit_once('/') {
        Some((d, leaf)) => (d.to_owned(), leaf.to_owned()),
        None => (String::new(), normalized),
    })
}

fn compress_to_db(c: Option<Compression>) -> Option<&'static str> {
    match c {
        None | Some(Compression::Off) => None,
        Some(Compression::Gzip) => Some("gzip"),
        Some(Compression::Zstd) => Some("zstd"),
    }
}

fn compress_from_db(s: Option<&str>) -> Option<Compression> {
    match s {
        Some("gzip") => Some(Compression::Gzip),
        Some("zstd") => Some(Compression::Zstd),
        _ => None,
    }
}

/// Ensures the `hybrid_policy_sync` tables exist in the shared `state.db`.
pub fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_versions(
            module TEXT PRIMARY KEY,
            version INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS detected_file_preprocessors(
            path TEXT PRIMARY KEY,
            crypt INTEGER NOT NULL,
            compress TEXT,
            chunk_kind TEXT,
            chunk_size INTEGER,
            clsy_suffix INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS dir_policy_files(
            dir_path TEXT PRIMARY KEY,
            revision INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            writer_device_id TEXT NOT NULL,
            remote_etag TEXT,
            remote_mtime_ms INTEGER,
            remote_size INTEGER,
            pending_publish INTEGER NOT NULL,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS workspace_meta_sync(
            id INTEGER PRIMARY KEY CHECK(id=1),
            enabled INTEGER NOT NULL,
            remote_meta_path TEXT NOT NULL,
            revision INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            writer_device_id TEXT NOT NULL,
            remote_etag TEXT,
            remote_mtime_ms INTEGER,
            remote_size INTEGER,
            pending_publish INTEGER NOT NULL,
            payload_json TEXT NOT NULL
        );",
    )?;
    let existing: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module=?1",
            [MODULE],
            |r| r.get(0),
        )
        .optional()?;
    match existing {
        None => {
            conn.execute(
                "INSERT INTO schema_versions(module, version) VALUES (?1, ?2)",
                params![MODULE, SCHEMA_VERSION],
            )?;
        }
        Some(v) => {
            ensure!(
                v == SCHEMA_VERSION,
                "unsupported hybrid_policy_sync schema version v{v} (expected v{SCHEMA_VERSION})"
            );
        }
    }
    Ok(())
}

/// Records sticky auto-detected preprocessor attributes for a single file.
pub fn record_detected_file(
    conn: &Connection,
    rel_path: &str,
    detected: &DetectedFilePreprocessors,
    now_ms: u64,
) -> Result<()> {
    let path = validate_remote_meta_path(rel_path)?;
    conn.execute(
        "INSERT INTO detected_file_preprocessors(path, crypt, compress, chunk_kind, chunk_size, clsy_suffix, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(path) DO UPDATE SET
           crypt=excluded.crypt,
           compress=excluded.compress,
           chunk_kind=excluded.chunk_kind,
           chunk_size=excluded.chunk_size,
           clsy_suffix=excluded.clsy_suffix,
           updated_at_ms=excluded.updated_at_ms",
        params![
            path,
            i64::from(detected.crypt),
            compress_to_db(detected.compress),
            detected.chunk_kind.map(DetectedChunkKind::as_str),
            detected.chunk_size.map(|v| v as i64),
            i64::from(detected.clsy_suffix),
            now_ms as i64,
        ],
    )?;
    Ok(())
}

/// Loads sticky auto-detected preprocessor attributes for a single file.
pub fn load_detected_file(
    conn: &Connection,
    rel_path: &str,
) -> Result<Option<DetectedFilePreprocessors>> {
    let path = validate_remote_meta_path(rel_path)?;
    let row = conn
        .query_row(
            "SELECT crypt, compress, chunk_kind, chunk_size, clsy_suffix
             FROM detected_file_preprocessors WHERE path=?1",
            [path],
            |r| {
                let crypt: i64 = r.get(0)?;
                let compress: Option<String> = r.get(1)?;
                let chunk_kind: Option<String> = r.get(2)?;
                let chunk_size: Option<i64> = r.get(3)?;
                let clsy: i64 = r.get(4)?;
                Ok(DetectedFilePreprocessors {
                    crypt: crypt != 0,
                    compress: compress_from_db(compress.as_deref()),
                    chunk_kind: chunk_kind.as_deref().and_then(DetectedChunkKind::from_db_str),
                    chunk_size: chunk_size.filter(|&v| v > 0).map(|v| v as u64),
                    clsy_suffix: clsy != 0,
                })
            },
        )
        .optional()?;
    Ok(row)
}

fn load_dir_row(
    conn: &Connection,
    dir_path: &str,
) -> Result<Option<(u64, u64, String, Option<String>, Option<i64>, Option<i64>, StoredDirPolicyPayload)>>
{
    let row = conn
        .query_row(
            "SELECT revision, updated_at_ms, writer_device_id, remote_etag, remote_mtime_ms, remote_size, payload_json
             FROM dir_policy_files WHERE dir_path=?1",
            [dir_path],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((rev, ts, dev, etag, mtime, size, json)) => {
            let payload: StoredDirPolicyPayload =
                serde_json::from_str(&json).context("parse stored dir_policy_files payload")?;
            Ok(Some((rev, ts, dev, etag, mtime, size, payload)))
        }
    }
}

/// Counts strict descendant directories that independently configure filename encryption.
/// Used both for conflict checks and for the parent disable confirmation message.
pub fn count_encrypted_descendants(conn: &Connection, dir_path: &str) -> Result<usize> {
    let dir = normalize_dir_path(dir_path)?;
    let rows: Vec<String> = if dir.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM dir_policy_files WHERE dir_path != ''",
        )?;
        let out = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    } else {
        let prefix = format!("{dir}/%");
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM dir_policy_files WHERE dir_path LIKE ?1",
        )?;
        let out = stmt
            .query_map([prefix], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    };
    let mut count = 0usize;
    for json in rows {
        let payload: StoredDirPolicyPayload =
            serde_json::from_str(&json).context("parse stored dir_policy_files payload")?;
        if payload
            .directory_patch
            .and_then(|p| p.name)
            .is_some_and(|m| m != NameMode::Plain)
        {
            count += 1;
        }
    }
    Ok(count)
}

/// Inserts or updates a local per-directory policy and returns the pending
/// remote `_cloudsync-policy_.txt` mutation. Automatically deletes empty rows.
pub fn upsert_dir_policy_local(
    conn: &Connection,
    dir_path: &str,
    directory_patch: Option<Patch>,
    file_overrides: BTreeMap<String, Patch>,
    writer_device_id: &str,
    now_ms: u64,
) -> Result<DirPolicySyncAction> {
    let dir = normalize_dir_path(dir_path)?;
    if let Some(patch) = directory_patch.as_ref() {
        // Monotonic filename encryption: check every strict ancestor directory.
        let mut ancestors = Vec::new();
        if !dir.is_empty() {
            ancestors.push(String::new());
            let parts: Vec<&str> = dir.split('/').collect();
            let mut cur = String::new();
            for seg in &parts[..parts.len().saturating_sub(1)] {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(seg);
                ancestors.push(cur.clone());
            }
        }
        for anc in ancestors {
            if let Some((_, _, _, _, _, _, payload)) = load_dir_row(conn, &anc)? {
                if let Some(anc_name) = payload
                    .directory_patch
                    .and_then(|p| p.name)
                    .filter(|&m| m != NameMode::Plain)
                {
                    validate_ancestor_name_mode(anc_name, patch)?;
                    break;
                }
            }
        }
        // Child-first -> parent-later check: refuse conflicting descendant mode,
        // allow matching mode while preserving the child's independent rule.
        if let Some(parent_mode) = patch.name.filter(|&m| m != NameMode::Plain) {
            let desc_rows: Vec<(String, String)> = if dir.is_empty() {
                let mut stmt = conn.prepare(
                    "SELECT dir_path, payload_json FROM dir_policy_files WHERE dir_path != ''",
                )?;
                let out = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                out
            } else {
                let prefix = format!("{dir}/%");
                let mut stmt = conn.prepare(
                    "SELECT dir_path, payload_json FROM dir_policy_files WHERE dir_path LIKE ?1",
                )?;
                let out = stmt
                    .query_map([prefix], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                out
            };
            for (desc_dir, json) in desc_rows {
                let desc_payload: StoredDirPolicyPayload =
                    serde_json::from_str(&json).context("parse stored dir_policy_files payload")?;
                if let Some(desc_mode) = desc_payload
                    .directory_patch
                    .and_then(|p| p.name)
                    .filter(|&m| m != NameMode::Plain)
                {
                    ensure!(
                        desc_mode == parent_mode,
                        "descendant folder '{desc_dir}' already uses a different filename encryption mode ({desc_mode:?}); align or remove its override first"
                    );
                }
            }
        }
    }
    let existing = load_dir_row(conn, &dir)?;
    let next_rev = existing.as_ref().map_or(1, |(r, ..)| r + 1);
    let file = DirPolicyFileV1::new(
        next_rev,
        now_ms,
        writer_device_id.to_owned(),
        directory_patch,
        file_overrides,
    );
    if file.is_empty() {
        conn.execute("DELETE FROM dir_policy_files WHERE dir_path=?1", [&dir])?;
        return Ok(DirPolicySyncAction::Delete { dir_path: dir });
    }
    let payload = StoredDirPolicyPayload {
        directory_patch: file.directory_patch,
        file_overrides: file.file_overrides.clone(),
    };
    let payload_json = serde_json::to_string(&payload)?;
    conn.execute(
        "INSERT INTO dir_policy_files(dir_path, revision, updated_at_ms, writer_device_id, remote_etag, remote_mtime_ms, remote_size, pending_publish, payload_json)
         VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, 1, ?5)
         ON CONFLICT(dir_path) DO UPDATE SET
           revision=excluded.revision,
           updated_at_ms=excluded.updated_at_ms,
           writer_device_id=excluded.writer_device_id,
           pending_publish=1,
           payload_json=excluded.payload_json",
        params![
            dir,
            file.revision as i64,
            file.updated_at_ms as i64,
            file.writer_device_id,
            payload_json,
        ],
    )?;
    Ok(DirPolicySyncAction::Upsert {
        dir_path: dir,
        file,
    })
}

/// Fast-path check whether a remote `_cloudsync-policy_.txt` changed relative to cache.
pub fn remote_dir_policy_unchanged(
    conn: &Connection,
    dir_path: &str,
    etag: Option<&str>,
    mtime_ms: Option<i64>,
    size: Option<i64>,
) -> Result<bool> {
    let dir = normalize_dir_path(dir_path)?;
    let Some((_, _, _, cached_etag, cached_mtime, cached_size, _)) = load_dir_row(conn, &dir)?
    else {
        return Ok(false);
    };
    if let (Some(a), Some(b)) = (etag, cached_etag.as_deref()) {
        if !a.is_empty() && a == b {
            return Ok(true);
        }
    }
    Ok(mtime_ms.is_some()
        && size.is_some()
        && mtime_ms == cached_mtime
        && size == cached_size)
}

/// Inspects descendant directories for filename-encryption mode conflicts
/// so the UI can ask the user how to resolve them instead of failing silently.
pub fn inspect_parent_name_conflicts(
    conn: &Connection,
    dir_path: &str,
    requested_mode: NameMode,
) -> Result<Option<DescendantNameConflict>> {
    if requested_mode == NameMode::Plain {
        return Ok(None);
    }
    let dir = normalize_dir_path(dir_path)?;
    let desc_rows: Vec<(String, String)> = if dir.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT dir_path, payload_json FROM dir_policy_files WHERE dir_path != '' ORDER BY dir_path",
        )?;
        let out = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    } else {
        let prefix = format!("{dir}/%");
        let mut stmt = conn.prepare(
            "SELECT dir_path, payload_json FROM dir_policy_files WHERE dir_path LIKE ?1 ORDER BY dir_path",
        )?;
        let out = stmt
            .query_map([prefix], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    };
    let mut conflicting_children = Vec::new();
    for (desc_dir, json) in desc_rows {
        let desc_payload: StoredDirPolicyPayload =
            serde_json::from_str(&json).context("parse stored dir_policy_files payload")?;
        if let Some(desc_mode) = desc_payload
            .directory_patch
            .and_then(|p| p.name)
            .filter(|&m| m != NameMode::Plain && m != requested_mode)
        {
            conflicting_children.push((desc_dir, desc_mode));
        }
    }
    if conflicting_children.is_empty() {
        return Ok(None);
    }
    Ok(Some(DescendantNameConflict {
        parent_dir: dir,
        requested_mode,
        conflicting_children,
    }))
}

/// Applies a parent directory filename-encryption update using the user's
/// explicit conflict resolution choice (`AlignChildrenToParent`, `AdoptChildMode`, or `Cancel`).
pub fn apply_parent_name_with_resolution(
    conn: &Connection,
    dir_path: &str,
    mut directory_patch: Patch,
    file_overrides: BTreeMap<String, Patch>,
    resolution: DescendantNameConflictChoice,
    writer_device_id: &str,
    now_ms: u64,
) -> Result<Vec<DirPolicySyncAction>> {
    let dir = normalize_dir_path(dir_path)?;
    let requested = directory_patch
        .name
        .filter(|&m| m != NameMode::Plain)
        .context("expected non-Plain filename encryption mode")?;
    let mut actions = Vec::new();
    match resolution {
        DescendantNameConflictChoice::Cancel => return Ok(actions),
        DescendantNameConflictChoice::AlignChildrenToParent => {
            if let Some(conflict) = inspect_parent_name_conflicts(conn, &dir, requested)? {
                for (child_dir, _) in conflict.conflicting_children {
                    if let Some((_, _, _, _, _, _, payload)) = load_dir_row(conn, &child_dir)? {
                        let mut next_patch = payload.directory_patch;
                        if let Some(ref mut p) = next_patch {
                            p.name = None;
                        }
                        actions.push(upsert_dir_policy_local(
                            conn,
                            &child_dir,
                            next_patch,
                            payload.file_overrides,
                            writer_device_id,
                            now_ms,
                        )?);
                    }
                }
            }
            actions.push(upsert_dir_policy_local(
                conn,
                &dir,
                Some(directory_patch),
                file_overrides,
                writer_device_id,
                now_ms,
            )?);
        }
        DescendantNameConflictChoice::AdoptChildMode(mode) => {
            ensure!(mode != NameMode::Plain, "cannot adopt Plain mode");
            ensure!(
                inspect_parent_name_conflicts(conn, &dir, mode)?.is_none(),
                "some descendant directories use a different filename encryption mode than {mode:?}"
            );
            directory_patch.name = Some(mode);
            actions.push(upsert_dir_policy_local(
                conn,
                &dir,
                Some(directory_patch),
                file_overrides,
                writer_device_id,
                now_ms,
            )?);
        }
    }
    Ok(actions)
}

/// Checks a fetched remote `_cloudsync-policy_.txt` against local state.
/// When local has unpublished edits (`pending_publish = 1`) and the remote
/// payload differs, returns `ConflictPending` so the UI asks the user instead
/// of silently failing or overwriting.
pub fn apply_remote_dir_policy_checked(
    conn: &Connection,
    dir_path: &str,
    etag: Option<&str>,
    mtime_ms: Option<i64>,
    size: Option<i64>,
    raw_bytes: &[u8],
) -> Result<RemotePolicyApplyOutcome> {
    let dir = normalize_dir_path(dir_path)?;
    if remote_dir_policy_unchanged(conn, &dir, etag, mtime_ms, size)? {
        return Ok(RemotePolicyApplyOutcome::Unchanged);
    }
    let remote = DirPolicyFileV1::decode_txt(raw_bytes)?;
    let remote_payload = StoredDirPolicyPayload {
        directory_patch: remote.directory_patch,
        file_overrides: remote.file_overrides.clone(),
    };
    let pending: Option<(i64, u64, u64, String)> = conn
        .query_row(
            "SELECT pending_publish, revision, updated_at_ms, payload_json FROM dir_policy_files WHERE dir_path=?1",
            [&dir],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64, r.get(3)?)),
        )
        .optional()?;
    if let Some((is_pending, local_rev, local_ts, local_json)) = pending {
        let local_payload: StoredDirPolicyPayload =
            serde_json::from_str(&local_json).context("parse stored dir_policy_files payload")?;
        if is_pending != 0 && local_payload != remote_payload {
            return Ok(RemotePolicyApplyOutcome::ConflictPending {
                local_revision: local_rev,
                remote_revision: remote.revision,
                local_updated_at_ms: local_ts,
                remote_updated_at_ms: remote.updated_at_ms,
            });
        }
        if !should_adopt_remote(local_rev, local_ts, remote.revision, remote.updated_at_ms) {
            return Ok(RemotePolicyApplyOutcome::KeptLocalNewer);
        }
    }
    let adopted = apply_remote_dir_policy(conn, &dir, etag, mtime_ms, size, raw_bytes)?;
    Ok(if adopted {
        RemotePolicyApplyOutcome::Adopted
    } else {
        RemotePolicyApplyOutcome::Unchanged
    })
}

/// Applies the user's explicit choice for a concurrent remote/local directory policy conflict.
pub fn resolve_remote_dir_policy_conflict(
    conn: &Connection,
    dir_path: &str,
    etag: Option<&str>,
    mtime_ms: Option<i64>,
    size: Option<i64>,
    raw_bytes: &[u8],
    choice: ConcurrentPolicyConflictChoice,
    writer_device_id: &str,
    now_ms: u64,
) -> Result<Option<DirPolicySyncAction>> {
    let dir = normalize_dir_path(dir_path)?;
    match choice {
        ConcurrentPolicyConflictChoice::Defer => Ok(None),
        ConcurrentPolicyConflictChoice::KeepRemote => {
            let remote = DirPolicyFileV1::decode_txt(raw_bytes)?;
            if remote.is_empty() {
                conn.execute("DELETE FROM dir_policy_files WHERE dir_path=?1", [&dir])?;
                return Ok(None);
            }
            let payload_json = serde_json::to_string(&StoredDirPolicyPayload {
                directory_patch: remote.directory_patch,
                file_overrides: remote.file_overrides,
            })?;
            conn.execute(
                "INSERT INTO dir_policy_files(dir_path, revision, updated_at_ms, writer_device_id, remote_etag, remote_mtime_ms, remote_size, pending_publish, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
                 ON CONFLICT(dir_path) DO UPDATE SET
                   revision=excluded.revision,
                   updated_at_ms=excluded.updated_at_ms,
                   writer_device_id=excluded.writer_device_id,
                   remote_etag=excluded.remote_etag,
                   remote_mtime_ms=excluded.remote_mtime_ms,
                   remote_size=excluded.remote_size,
                   pending_publish=0,
                   payload_json=excluded.payload_json",
                params![
                    dir,
                    remote.revision as i64,
                    remote.updated_at_ms as i64,
                    remote.writer_device_id,
                    etag,
                    mtime_ms,
                    size,
                    payload_json,
                ],
            )?;
            Ok(None)
        }
        ConcurrentPolicyConflictChoice::KeepLocal => {
            let remote = DirPolicyFileV1::decode_txt(raw_bytes)?;
            let Some((local_rev, _, _, _, _, _, payload)) = load_dir_row(conn, &dir)? else {
                return Ok(None);
            };
            let next_rev = local_rev.max(remote.revision) + 1;
            let file = DirPolicyFileV1::new(
                next_rev,
                now_ms,
                writer_device_id.to_owned(),
                payload.directory_patch,
                payload.file_overrides.clone(),
            );
            let payload_json = serde_json::to_string(&StoredDirPolicyPayload {
                directory_patch: file.directory_patch,
                file_overrides: file.file_overrides.clone(),
            })?;
            conn.execute(
                "UPDATE dir_policy_files SET revision=?1, updated_at_ms=?2, writer_device_id=?3, pending_publish=1, payload_json=?4 WHERE dir_path=?5",
                params![
                    next_rev as i64,
                    now_ms as i64,
                    writer_device_id,
                    payload_json,
                    dir,
                ],
            )?;
            Ok(Some(DirPolicySyncAction::Upsert {
                dir_path: dir,
                file,
            }))
        }
    }
}

/// Applies a fetched remote `_cloudsync-policy_.txt` if newer by simplified LWW.
/// Returns `Ok(true)` when adopted into SQLite.
pub fn apply_remote_dir_policy(
    conn: &Connection,
    dir_path: &str,
    etag: Option<&str>,
    mtime_ms: Option<i64>,
    size: Option<i64>,
    raw_bytes: &[u8],
) -> Result<bool> {
    let dir = normalize_dir_path(dir_path)?;
    if remote_dir_policy_unchanged(conn, &dir, etag, mtime_ms, size)? {
        return Ok(false);
    }
    let remote = DirPolicyFileV1::decode_txt(raw_bytes)?;
    if let Some((local_rev, local_ts, ..)) = load_dir_row(conn, &dir)? {
        if !should_adopt_remote(local_rev, local_ts, remote.revision, remote.updated_at_ms) {
            return Ok(false);
        }
    }
    if remote.is_empty() {
        conn.execute("DELETE FROM dir_policy_files WHERE dir_path=?1", [&dir])?;
        return Ok(true);
    }
    let payload_json = serde_json::to_string(&StoredDirPolicyPayload {
        directory_patch: remote.directory_patch,
        file_overrides: remote.file_overrides,
    })?;
    conn.execute(
        "INSERT INTO dir_policy_files(dir_path, revision, updated_at_ms, writer_device_id, remote_etag, remote_mtime_ms, remote_size, pending_publish, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
         ON CONFLICT(dir_path) DO UPDATE SET
           revision=excluded.revision,
           updated_at_ms=excluded.updated_at_ms,
           writer_device_id=excluded.writer_device_id,
           remote_etag=excluded.remote_etag,
           remote_mtime_ms=excluded.remote_mtime_ms,
           remote_size=excluded.remote_size,
           pending_publish=0,
           payload_json=excluded.payload_json",
        params![
            dir,
            remote.revision as i64,
            remote.updated_at_ms as i64,
            remote.writer_device_id,
            etag,
            mtime_ms,
            size,
            payload_json,
        ],
    )?;
    Ok(true)
}

/// Reproduces the exact `_cloudsync-policy_.txt` structure from the local index DB.
pub fn reproduce_dir_policy_file(
    conn: &Connection,
    dir_path: &str,
) -> Result<Option<DirPolicyFileV1>> {
    let dir = normalize_dir_path(dir_path)?;
    let Some((rev, ts, dev, _, _, _, payload)) = load_dir_row(conn, &dir)? else {
        return Ok(None);
    };
    let file = DirPolicyFileV1::new(rev, ts, dev, payload.directory_patch, payload.file_overrides);
    Ok((!file.is_empty()).then_some(file))
}

/// Cleans up sticky detection and any stale `file_overrides` entry after a file
/// is deleted. If the parent directory policy becomes empty, emits `Delete`.
pub fn on_file_deleted(
    conn: &Connection,
    rel_path: &str,
    writer_device_id: &str,
    now_ms: u64,
) -> Result<Option<DirPolicySyncAction>> {
    let normalized = validate_remote_meta_path(rel_path)?;
    conn.execute(
        "DELETE FROM detected_file_preprocessors WHERE path=?1",
        [&normalized],
    )?;
    let (dir, leaf) = split_rel_file(&normalized)?;
    let Some((_, _, _, _, _, _, mut payload)) = load_dir_row(conn, &dir)? else {
        return Ok(None);
    };
    if payload.file_overrides.remove(&leaf).is_none() {
        return Ok(None);
    }
    Ok(Some(upsert_dir_policy_local(
        conn,
        &dir,
        payload.directory_patch,
        payload.file_overrides,
        writer_device_id,
        now_ms,
    )?))
}

/// Updates sticky detection and migrates any `file_overrides` entry when a file
/// is renamed or moved. Emits `Delete` for a source directory policy that becomes empty.
pub fn on_file_moved(
    conn: &Connection,
    old_path: &str,
    new_path: &str,
    writer_device_id: &str,
    now_ms: u64,
) -> Result<Vec<DirPolicySyncAction>> {
    let old_norm = validate_remote_meta_path(old_path)?;
    let new_norm = validate_remote_meta_path(new_path)?;
    if old_norm == new_norm {
        return Ok(Vec::new());
    }
    conn.execute(
        "DELETE FROM detected_file_preprocessors WHERE path=?1",
        [&new_norm],
    )?;
    conn.execute(
        "UPDATE detected_file_preprocessors SET path=?1, updated_at_ms=?2 WHERE path=?3",
        params![new_norm, now_ms as i64, old_norm],
    )?;
    let (old_dir, old_leaf) = split_rel_file(&old_norm)?;
    let (new_dir, new_leaf) = split_rel_file(&new_norm)?;
    let mut actions = Vec::new();
    let Some((_, _, _, _, _, _, mut old_payload)) = load_dir_row(conn, &old_dir)? else {
        return Ok(actions);
    };
    let Some(moved_patch) = old_payload.file_overrides.remove(&old_leaf) else {
        return Ok(actions);
    };
    if old_dir == new_dir {
        old_payload.file_overrides.insert(new_leaf, moved_patch);
        actions.push(upsert_dir_policy_local(
            conn,
            &old_dir,
            old_payload.directory_patch,
            old_payload.file_overrides,
            writer_device_id,
            now_ms,
        )?);
    } else {
        actions.push(upsert_dir_policy_local(
            conn,
            &old_dir,
            old_payload.directory_patch,
            old_payload.file_overrides,
            writer_device_id,
            now_ms,
        )?);
        let (dst_dir_patch, mut dst_overrides) = load_dir_row(conn, &new_dir)?
            .map(|(_, _, _, _, _, _, p)| (p.directory_patch, p.file_overrides))
            .unwrap_or_default();
        dst_overrides.insert(new_leaf, moved_patch);
        actions.push(upsert_dir_policy_local(
            conn,
            &new_dir,
            dst_dir_patch,
            dst_overrides,
            writer_device_id,
            now_ms,
        )?);
    }
    Ok(actions)
}

/// Cascades cleanup of detected file rows and directory policy rows for a deleted directory.
pub fn on_dir_deleted(conn: &Connection, dir_path: &str) -> Result<usize> {
    let dir = normalize_dir_path(dir_path)?;
    if dir.is_empty() {
        let a = conn.execute("DELETE FROM detected_file_preprocessors", [])?;
        let b = conn.execute("DELETE FROM dir_policy_files", [])?;
        return Ok(a + b);
    }
    let prefix = format!("{dir}/%");
    let a = conn.execute(
        "DELETE FROM detected_file_preprocessors WHERE path LIKE ?1",
        [&prefix],
    )?;
    let b = conn.execute(
        "DELETE FROM dir_policy_files WHERE dir_path=?1 OR dir_path LIKE ?2",
        params![dir, prefix],
    )?;
    Ok(a + b)
}

/// Rewrites subtree prefixes for both detected file rows and directory policy rows on dir move.
pub fn on_dir_moved(conn: &Connection, old_dir: &str, new_dir: &str) -> Result<usize> {
    let old_norm = normalize_dir_path(old_dir)?;
    let new_norm = normalize_dir_path(new_dir)?;
    ensure!(!old_norm.is_empty(), "cannot move workspace root");
    if old_norm == new_norm {
        return Ok(0);
    }
    let old_prefix = format!("{old_norm}/");
    let old_like = format!("{old_prefix}%");
    let mut moved = 0usize;

    let file_paths: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT path FROM detected_file_preprocessors WHERE path LIKE ?1",
        )?;
        let out = stmt
            .query_map([&old_like], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    };
    for p in file_paths {
        let suffix = &p[old_prefix.len()..];
        let dest = if new_norm.is_empty() {
            suffix.to_owned()
        } else {
            format!("{new_norm}/{suffix}")
        };
        conn.execute(
            "DELETE FROM detected_file_preprocessors WHERE path=?1",
            [&dest],
        )?;
        conn.execute(
            "UPDATE detected_file_preprocessors SET path=?1 WHERE path=?2",
            params![dest, p],
        )?;
        moved += 1;
    }

    let dir_paths: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT dir_path FROM dir_policy_files WHERE dir_path=?1 OR dir_path LIKE ?2",
        )?;
        let out = stmt
            .query_map(params![old_norm, old_like], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out
    };
    for d in dir_paths {
        let dest = if d == old_norm {
            new_norm.clone()
        } else {
            let suffix = &d[old_prefix.len()..];
            if new_norm.is_empty() {
                suffix.to_owned()
            } else {
                format!("{new_norm}/{suffix}")
            }
        };
        conn.execute("DELETE FROM dir_policy_files WHERE dir_path=?1", [&dest])?;
        conn.execute(
            "UPDATE dir_policy_files SET dir_path=?1 WHERE dir_path=?2",
            params![dest, d],
        )?;
        moved += 1;
    }
    Ok(moved)
}

/// Saves or updates Layer 3 optional workspace-level meta sync configuration.
pub fn configure_workspace_meta_sync(
    conn: &Connection,
    enabled: bool,
    remote_meta_path: &str,
    meta: &WorkspaceMetaSyncFileV1,
) -> Result<()> {
    let path = if enabled {
        validate_remote_meta_path(remote_meta_path)?
    } else if remote_meta_path.trim().is_empty() {
        String::new()
    } else {
        validate_remote_meta_path(remote_meta_path)?
    };
    meta.validate()?;
    let payload_json = serde_json::to_string(meta)?;
    conn.execute(
        "INSERT INTO workspace_meta_sync(id, enabled, remote_meta_path, revision, updated_at_ms, writer_device_id, remote_etag, remote_mtime_ms, remote_size, pending_publish, payload_json)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
           enabled=excluded.enabled,
           remote_meta_path=excluded.remote_meta_path,
           revision=excluded.revision,
           updated_at_ms=excluded.updated_at_ms,
           writer_device_id=excluded.writer_device_id,
           pending_publish=excluded.pending_publish,
           payload_json=excluded.payload_json",
        params![
            i64::from(enabled),
            path,
            meta.revision as i64,
            meta.updated_at_ms as i64,
            meta.writer_device_id,
            i64::from(enabled),
            payload_json,
        ],
    )?;
    Ok(())
}

/// Reproduces the optional workspace-level meta file from the local index DB.
pub fn reproduce_workspace_meta_file(
    conn: &Connection,
) -> Result<Option<(String, WorkspaceMetaSyncFileV1)>> {
    let row = conn
        .query_row(
            "SELECT enabled, remote_meta_path, payload_json FROM workspace_meta_sync WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((enabled, path, json)) = row else {
        return Ok(None);
    };
    if enabled == 0 || path.is_empty() {
        return Ok(None);
    }
    let parsed: WorkspaceMetaSyncFileV1 =
        serde_json::from_str(&json).context("parse stored workspace_meta_sync payload")?;
    parsed.validate()?;
    Ok(Some((path, parsed)))
}

/// Resolves the complete cached upload plan for `rel_path` strictly from local SQLite.
pub fn resolve_cached_upload_plan(
    conn: &Connection,
    rel_path: &str,
    workspace_default: Effective,
    workspace_chunk_size: Option<u64>,
    directory_upload_limit: Option<u64>,
    explicit_file_override: Option<Patch>,
) -> Result<CachedUploadPlan> {
    let normalized = validate_remote_meta_path(rel_path)?;
    let (parent_dir, leaf) = split_rel_file(&normalized)?;
    let mut ancestors = vec![String::new()];
    if !parent_dir.is_empty() {
        let mut cur = String::new();
        for seg in parent_dir.split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            ancestors.push(cur.clone());
        }
    }
    let mut dir_patches = Vec::new();
    let mut direct_file_override = None;
    for anc in &ancestors {
        if let Some((_, _, _, _, _, _, payload)) = load_dir_row(conn, anc)? {
            if let Some(p) = payload.directory_patch {
                dir_patches.push(p);
            }
            if anc == &parent_dir {
                direct_file_override = payload.file_overrides.get(&leaf).copied();
            }
        }
    }
    let detected = load_detected_file(conn, &normalized)?;
    let effective = resolve_upload_effective(
        workspace_default,
        &dir_patches,
        direct_file_override,
        detected.as_ref(),
        explicit_file_override,
    );
    let chunk_size = resolve_effective_chunk_size(
        workspace_chunk_size,
        detected.as_ref().and_then(|d| d.chunk_size),
        directory_upload_limit,
    );
    Ok(CachedUploadPlan {
        effective,
        chunk_size,
        detected_chunk_kind: detected.as_ref().and_then(|d| d.chunk_kind),
        detected_clsy_suffix: detected.as_ref().is_some_and(|d| d.clsy_suffix),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::processor_policy::NameMode;

    fn test_conn() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        ensure_schema(&conn)?;
        Ok(conn)
    }

    #[test]
    fn delete_and_move_clean_up_empty_dir_policy_and_detected_rows() -> Result<()> {
        let conn = test_conn()?;
        let det = DetectedFilePreprocessors {
            crypt: true,
            compress: Some(Compression::Zstd),
            chunk_kind: Some(DetectedChunkKind::Rclone),
            chunk_size: Some(4 * 1024 * 1024),
            clsy_suffix: true,
        };
        record_detected_file(&conn, "docs/a.bin", &det, 100)?;
        let overrides = BTreeMap::from([(
            "a.bin".to_owned(),
            Patch {
                content_crypt: Some(true),
                ..Default::default()
            },
        )]);
        let action = upsert_dir_policy_local(&conn, "docs", None, overrides, "dev-a", 100)?;
        assert!(matches!(action, DirPolicySyncAction::Upsert { .. }));

        // Move across dirs migrates sticky detection & override, and deletes empty source policy
        let actions = on_file_moved(&conn, "docs/a.bin", "archive/b.bin", "dev-a", 200)?;
        assert_eq!(actions.len(), 2);
        assert!(matches!(&actions[0], DirPolicySyncAction::Delete { dir_path } if dir_path == "docs"));
        assert!(matches!(&actions[1], DirPolicySyncAction::Upsert { dir_path, .. } if dir_path == "archive"));
        assert!(load_detected_file(&conn, "docs/a.bin")?.is_none());
        assert_eq!(load_detected_file(&conn, "archive/b.bin")?, Some(det));
        assert!(reproduce_dir_policy_file(&conn, "docs")?.is_none());
        assert!(reproduce_dir_policy_file(&conn, "archive")?.is_some());

        // Deleting moved file removes detection and deletes empty destination policy
        let del = on_file_deleted(&conn, "archive/b.bin", "dev-a", 300)?;
        assert!(matches!(del, Some(DirPolicySyncAction::Delete { ref dir_path }) if dir_path == "archive"));
        assert!(load_detected_file(&conn, "archive/b.bin")?.is_none());
        assert!(reproduce_dir_policy_file(&conn, "archive")?.is_none());
        Ok(())
    }

    #[test]
    fn dir_move_and_delete_rewrite_and_cascade_subtree() -> Result<()> {
        let conn = test_conn()?;
        record_detected_file(
            &conn,
            "team/sub/file.txt",
            &DetectedFilePreprocessors {
                compress: Some(Compression::Gzip),
                ..Default::default()
            },
            10,
        )?;
        upsert_dir_policy_local(
            &conn,
            "team/sub",
            Some(Patch {
                compress: Some(Compression::Zstd),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            10,
        )?;

        assert_eq!(on_dir_moved(&conn, "team", "renamed")?, 2);
        assert!(load_detected_file(&conn, "team/sub/file.txt")?.is_none());
        assert!(load_detected_file(&conn, "renamed/sub/file.txt")?.is_some());
        assert!(reproduce_dir_policy_file(&conn, "team/sub")?.is_none());
        assert!(reproduce_dir_policy_file(&conn, "renamed/sub")?.is_some());

        assert_eq!(on_dir_deleted(&conn, "renamed")?, 2);
        assert!(load_detected_file(&conn, "renamed/sub/file.txt")?.is_none());
        assert!(reproduce_dir_policy_file(&conn, "renamed/sub")?.is_none());
        Ok(())
    }

    #[test]
    fn remote_etag_fast_path_and_reproducible_workspace_meta() -> Result<()> {
        let conn = test_conn()?;
        let file = DirPolicyFileV1::new(
            1,
            100,
            "dev-b".into(),
            Some(Patch {
                compress: Some(Compression::Zstd),
                ..Default::default()
            }),
            BTreeMap::new(),
        );
        let bytes = file.encode_txt()?;
        assert!(apply_remote_dir_policy(&conn, "notes", Some("etag-1"), Some(100), Some(bytes.len() as i64), &bytes)?);
        assert!(remote_dir_policy_unchanged(&conn, "notes", Some("etag-1"), Some(100), Some(bytes.len() as i64))?);
        assert!(!apply_remote_dir_policy(&conn, "notes", Some("etag-1"), Some(100), Some(bytes.len() as i64), &bytes)?);

        // Cached upload plan resolves from SQLite with directory limit cap
        let plan = resolve_cached_upload_plan(
            &conn,
            "notes/new.md",
            Effective::default(),
            Some(8 * 1024 * 1024),
            Some(5 * 1024 * 1024),
            None,
        )?;
        assert_eq!(plan.effective.compress, Compression::Zstd);
        assert_eq!(plan.chunk_size, Some(5 * 1024 * 1024 - 4096));

        // Reproducible optional workspace meta file
        let meta = WorkspaceMetaSyncFileV1 {
            policy_schema_version: HYBRID_POLICY_SCHEMA_VERSION,
            min_reader_version: 1,
            required_features: vec![],
            revision: 1,
            updated_at_ms: 500,
            writer_device_id: "dev-a".into(),
            default_effective: Effective::default(),
            name_mode: NameMode::Plain,
            requires_key: false,
            extension_rules_raw: "exe=dat".into(),
            split_enabled: true,
            split_threshold_bytes: Some(64 * 1024 * 1024),
            split_chunk_bytes: Some(8 * 1024 * 1024),
            split_compat_mode: Some("rclone".into()),
            history_enabled: false,
            history_max_versions: None,
            history_recent_delete_seconds: 3600,
            recycle_enabled: None,
            recycle_delete_delay_seconds: 0,
            compression_levels_json: None,
        };
        configure_workspace_meta_sync(&conn, true, "personal/_cloudsync-workspace_.txt", &meta)?;
        let (path, reproduced) = reproduce_workspace_meta_file(&conn)?.unwrap();
        assert_eq!(path, "personal/_cloudsync-workspace_.txt");
        assert_eq!(reproduced, meta);
        Ok(())
    }

    #[test]
    fn child_directory_cannot_disable_ancestor_filename_encryption() -> Result<()> {
        let conn = test_conn()?;
        // 1. Both parent and child enable filename encryption.
        upsert_dir_policy_local(
            &conn,
            "vault",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            10,
        )?;
        upsert_dir_policy_local(
            &conn,
            "vault/sub",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            12,
        )?;
        // Child cannot explicitly cancel filename encryption (`Some(Plain)`).
        assert!(upsert_dir_policy_local(
            &conn,
            "vault/sub",
            Some(Patch {
                name: Some(NameMode::Plain),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            20,
        )
        .is_err());
        // Child may still change unrelated attributes like compression.
        assert!(upsert_dir_policy_local(
            &conn,
            "vault/sub",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                compress: Some(Compression::Zstd),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            20,
        )
        .is_ok());

        // 2. Removing parent's filename encryption preserves child's independent setting.
        upsert_dir_policy_local(&conn, "vault", None, BTreeMap::new(), "dev-a", 30)?;
        let parent_plan =
            resolve_cached_upload_plan(&conn, "vault/other.txt", Effective::default(), None, None, None)?;
        let child_plan =
            resolve_cached_upload_plan(&conn, "vault/sub/a.txt", Effective::default(), None, None, None)?;
        assert_eq!(parent_plan.effective.name, NameMode::Plain);
        assert_eq!(child_plan.effective.name, NameMode::StandardBase32);

        // 3. Re-enable parent + child2, then remove child2's own `name` (`None`) to inherit parent.
        upsert_dir_policy_local(
            &conn,
            "vault",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            40,
        )?;
        upsert_dir_policy_local(
            &conn,
            "vault/sub2",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            41,
        )?;
        let inherit_action =
            upsert_dir_policy_local(&conn, "vault/sub2", None, BTreeMap::new(), "dev-a", 42)?;
        assert!(matches!(inherit_action, DirPolicySyncAction::Delete { ref dir_path } if dir_path == "vault/sub2"));
        assert!(reproduce_dir_policy_file(&conn, "vault/sub2")?.is_none());
        let sub2_while_parent_on =
            resolve_cached_upload_plan(&conn, "vault/sub2/b.txt", Effective::default(), None, None, None)?;
        assert_eq!(sub2_while_parent_on.effective.name, NameMode::StandardBase32);
        // Once parent removes encryption too, sub2 inherits Plain cleanly.
        upsert_dir_policy_local(&conn, "vault", None, BTreeMap::new(), "dev-a", 43)?;
        let sub2_after_parent_off =
            resolve_cached_upload_plan(&conn, "vault/sub2/b.txt", Effective::default(), None, None, None)?;
        assert_eq!(sub2_after_parent_off.effective.name, NameMode::Plain);
        Ok(())
    }

    #[test]
    fn child_configured_first_then_parent_configured_preserves_child_and_menu_states() -> Result<()> {
        use cloudsync_base::hybrid_policy_sync::{
            resolve_filename_encryption_menu_state, FilenameEncryptionMenuState,
        };
        let conn = test_conn()?;
        // Child enables StandardBase32 first.
        upsert_dir_policy_local(
            &conn,
            "parent/child",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            10,
        )?;
        // Parent attempting conflicting StandardBase64 is rejected.
        assert!(upsert_dir_policy_local(
            &conn,
            "parent",
            Some(Patch {
                name: Some(NameMode::StandardBase64),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            20,
        )
        .is_err());
        // Parent enabling matching StandardBase32 succeeds and preserves child override.
        upsert_dir_policy_local(
            &conn,
            "parent",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            21,
        )?;
        assert_eq!(count_encrypted_descendants(&conn, "parent")?, 1);
        assert_eq!(
            resolve_filename_encryption_menu_state(
                None,
                Some(NameMode::StandardBase32),
                count_encrypted_descendants(&conn, "parent")?
            ),
            FilenameEncryptionMenuState::CanDisable {
                encrypted_descendant_count: 1
            }
        );
        assert_eq!(
            resolve_filename_encryption_menu_state(
                Some(NameMode::StandardBase32),
                Some(NameMode::StandardBase32),
                0
            ),
            FilenameEncryptionMenuState::CanDropOverrideToInherit {
                mode: NameMode::StandardBase32
            }
        );
        // Removing parent leaves child independently encrypted.
        upsert_dir_policy_local(&conn, "parent", None, BTreeMap::new(), "dev-a", 30)?;
        assert_eq!(
            resolve_cached_upload_plan(&conn, "parent/child/f.txt", Effective::default(), None, None, None)?
                .effective
                .name,
            NameMode::StandardBase32
        );
        // Re-enable parent and drop child override -> child becomes InheritedLocked.
        upsert_dir_policy_local(
            &conn,
            "parent",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            31,
        )?;
        upsert_dir_policy_local(&conn, "parent/child", None, BTreeMap::new(), "dev-a", 32)?;
        assert_eq!(count_encrypted_descendants(&conn, "parent")?, 0);
        assert_eq!(
            resolve_filename_encryption_menu_state(Some(NameMode::StandardBase32), None, 0),
            FilenameEncryptionMenuState::InheritedLocked {
                mode: NameMode::StandardBase32
            }
        );
        Ok(())
    }

    #[test]
    fn interactive_conflict_resolution_handles_all_user_choices() -> Result<()> {
        let conn = test_conn()?;
        // 1. Descendant filename-encryption mode conflict: child has Base32, parent wants Base64.
        upsert_dir_policy_local(
            &conn,
            "p/c",
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::new(),
            "dev-a",
            10,
        )?;
        let conflict = inspect_parent_name_conflicts(&conn, "p", NameMode::StandardBase64)?.unwrap();
        assert_eq!(conflict.uniform_child_mode(), Some(NameMode::StandardBase32));

        // Cancel leaves state untouched.
        assert!(apply_parent_name_with_resolution(
            &conn,
            "p",
            Patch { name: Some(NameMode::StandardBase64), ..Default::default() },
            BTreeMap::new(),
            DescendantNameConflictChoice::Cancel,
            "dev-a",
            11,
        )?
        .is_empty());
        assert!(reproduce_dir_policy_file(&conn, "p")?.is_none());

        // AdoptChildMode switches parent to Base32 cleanly.
        let adopted = apply_parent_name_with_resolution(
            &conn,
            "p",
            Patch { name: Some(NameMode::StandardBase64), ..Default::default() },
            BTreeMap::new(),
            DescendantNameConflictChoice::AdoptChildMode(NameMode::StandardBase32),
            "dev-a",
            12,
        )?;
        assert_eq!(adopted.len(), 1);
        assert_eq!(
            reproduce_dir_policy_file(&conn, "p")?.unwrap().directory_patch.unwrap().name,
            Some(NameMode::StandardBase32)
        );

        // AlignChildrenToParent drops child's conflicting override (deleting empty child policy) and applies Base64.
        upsert_dir_policy_local(&conn, "p", None, BTreeMap::new(), "dev-a", 13)?;
        let aligned = apply_parent_name_with_resolution(
            &conn,
            "p",
            Patch { name: Some(NameMode::StandardBase64), ..Default::default() },
            BTreeMap::new(),
            DescendantNameConflictChoice::AlignChildrenToParent,
            "dev-a",
            14,
        )?;
        assert!(matches!(&aligned[0], DirPolicySyncAction::Delete { dir_path } if dir_path == "p/c"));
        assert!(matches!(&aligned[1], DirPolicySyncAction::Upsert { dir_path, .. } if dir_path == "p"));
        assert!(reproduce_dir_policy_file(&conn, "p/c")?.is_none());

        // 2. Concurrent pending local edit vs remote policy edit -> ConflictPending -> KeepLocal / KeepRemote / Defer.
        upsert_dir_policy_local(
            &conn,
            "shared",
            Some(Patch { compress: Some(Compression::Zstd), ..Default::default() }),
            BTreeMap::new(),
            "dev-a",
            100,
        )?;
        let remote = DirPolicyFileV1::new(
            1,
            200,
            "dev-b".into(),
            Some(Patch { compress: Some(Compression::Gzip), ..Default::default() }),
            BTreeMap::new(),
        );
        let remote_bytes = remote.encode_txt()?;
        let outcome = apply_remote_dir_policy_checked(
            &conn,
            "shared",
            Some("e2"),
            Some(200),
            Some(remote_bytes.len() as i64),
            &remote_bytes,
        )?;
        assert!(matches!(outcome, RemotePolicyApplyOutcome::ConflictPending { .. }));

        // Defer keeps local pending state untouched.
        assert!(resolve_remote_dir_policy_conflict(
            &conn,
            "shared",
            Some("e2"),
            Some(200),
            Some(remote_bytes.len() as i64),
            &remote_bytes,
            ConcurrentPolicyConflictChoice::Defer,
            "dev-a",
            210,
        )?
        .is_none());
        assert_eq!(
            reproduce_dir_policy_file(&conn, "shared")?.unwrap().directory_patch.unwrap().compress,
            Some(Compression::Zstd)
        );

        // KeepLocal bumps revision above max(local, remote) + 1 and returns Upsert.
        let keep_local = resolve_remote_dir_policy_conflict(
            &conn,
            "shared",
            Some("e2"),
            Some(200),
            Some(remote_bytes.len() as i64),
            &remote_bytes,
            ConcurrentPolicyConflictChoice::KeepLocal,
            "dev-a",
            220,
        )?;
        assert!(matches!(keep_local, Some(DirPolicySyncAction::Upsert { ref file, .. }) if file.revision == 2));

        // KeepRemote adopts remote Gzip payload cleanly.
        assert!(resolve_remote_dir_policy_conflict(
            &conn,
            "shared",
            Some("e2"),
            Some(200),
            Some(remote_bytes.len() as i64),
            &remote_bytes,
            ConcurrentPolicyConflictChoice::KeepRemote,
            "dev-a",
            230,
        )?
        .is_none());
        assert_eq!(
            reproduce_dir_policy_file(&conn, "shared")?.unwrap().directory_patch.unwrap().compress,
            Some(Compression::Gzip)
        );
        Ok(())
    }
}
