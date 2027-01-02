//! Unified cross-driver auto-repair engine for CloudSync.
//!
//! Covers ALL storage backends (WPS 365, OneDrive, Google Drive, Direct
//! WebDAV/S3/FTP/FTPS/SFTP, Native, Mount, Serve) with two layers:
//!
//! 1. **Pre-startup configuration auto-repair** ([`auto_repair_storage_config`]):
//!    Fixes recoverable option drift (empty/malformed non-encrypted
//!    `transform_rules`, out-of-range compression levels, unaligned split chunk
//!    sizes, invalid `check_seconds`, `conflict_policy`, `thumbnail_policy`,
//!    OneDrive `account_type`, whitespace booleans, legacy delete-mode pairs,
//!    `extension_map`) while backing up the original JSON before rewriting.
//!    **Fail-closed invariant**: never strips or disables encryption options
//!    (`transform_rules`, `transform_write_levels`, `transform_encrypt`) when a
//!    workspace index contains encrypted rows, and never expands a missing
//!    `folders` scope to the whole drive.
//!
//! 2. **Runtime sync error classifier & bounded recovery** ([`AutoRepair`]):
//!    Classifies errors across every driver into fixed [`ErrorKind`] buckets
//!    and applies circuit-broken automatic recovery (transient lock retries,
//!    token/session refreshes, stale delta cursor resets, SQLite busy waits,
//!    concurrency pressure step-down, config hot-reload, one-shot read-only upload verification, and Explorer badge
//!    re-settlement). Non-recoverable or user-decision errors return
//!    [`RepairDecision::Escalate`] with zero destructive mutation.
//!
//! Never emits secrets, cookies, passphrases, or raw user file paths in logs
//! or `AUTO REPAIR` protocol events. Uses only small metadata/config file ops
//! and never spawns blocking I/O threads or Rayon pools.

use crate::storage_config::Config;
use crate::sync_protocol;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_STAGING_BACKUP_FILES: usize = 5;
static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_backup_tag() -> String {
    let ts = unix_secs();
    let pid = std::process::id();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{ts}-{pid}-{seq}")
}

fn write_verified_unique_backup(dest: &Path, raw_bytes: &[u8]) -> Result<()> {
    use std::io::Read;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .with_context(|| format!("create backup {}", dest.display()))?;
    f.write_all(raw_bytes)
        .with_context(|| format!("write backup {}", dest.display()))?;
    f.sync_all()
        .with_context(|| format!("sync backup {}", dest.display()))?;
    drop(f);
    let mut check = Vec::with_capacity(raw_bytes.len());
    fs::File::open(dest)
        .with_context(|| format!("reopen backup {}", dest.display()))?
        .take((raw_bytes.len() as u64).saturating_add(1))
        .read_to_end(&mut check)
        .with_context(|| format!("read back backup {}", dest.display()))?;
    anyhow::ensure!(
        check.as_slice() == raw_bytes,
        "backup readback mismatch for {}",
        dest.display()
    );
    Ok(())
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A single safe repair applied to a storage configuration file before startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigRepair {
    pub field: String,
    pub action: String,
}

// This is the existing bounded ASCII-marker heuristic, not a JSON parser or
// proof that an unmatched state is unencrypted. Keep overlap in bytes: a read
// boundary and the retained suffix need not be UTF-8 character boundaries.
fn onedrive_json_crypt_marker(mut reader: impl std::io::Read) -> std::io::Result<bool> {
    const CHUNK: usize = 64 * 1024;
    const OVERLAP: usize = 64;
    let codec = memchr::memmem::Finder::new(b"\"stored_codec\":\"");
    let spaced = memchr::memmem::Finder::new(b"\"stored_codec\": \"");
    let crypt = memchr::memmem::Finder::new(b"crypt\"");
    let combined = memchr::memmem::Finder::new(b"+crypt");
    #[repr(align(64))]
    struct SearchWindow([u8; CHUNK + OVERLAP]);
    let mut storage = SearchWindow([0; CHUNK + OVERLAP]);
    let buf = &mut storage.0;
    let mut tail = 0;
    loop {
        let n = reader.read(&mut buf[tail..tail + CHUNK])?;
        if n == 0 {
            return Ok(false);
        }
        let window = &buf[..tail + n];
        if (codec.find(window).is_some() || spaced.find(window).is_some())
            && (crypt.find(window).is_some() || combined.find(window).is_some())
        {
            return Ok(true);
        }
        let end = tail + n;
        tail = end.min(OVERLAP);
        buf.copy_within(end - tail..end, 0);
    }
}

/// Read-only check of the known workspace indexes in `state_dir` for encrypted
/// files. Config repair may strip encryption options when this is `false`, so
/// only a readable index without such rows, or no index at all, gives `false`.
/// A locked, corrupt or otherwise unqueryable index counts as encrypted.
pub fn workspace_has_encrypted_files(state_dir: Option<&Path>) -> bool {
    let Some(dir) = state_dir else {
        return false;
    };
    encryption_evidence(dir).unwrap_or(true)
}

fn encryption_evidence(dir: &Path) -> Result<bool> {
    // Independent LKG evidence outlives a damaged index. OneDrive's v2
    // SQLite authority supersedes the old JSON, but never a damaged main DB.
    if crate::db_recovery::lkg_encryption_evidence(dir) {
        return Ok(true);
    }
    let od_db=dir.join(crate::storage_config::ONEDRIVE_INDEX_NAME);
    let od_exists=match fs::symlink_metadata(&od_db){
        Ok(m)=>{anyhow::ensure!(m.is_file()&&!m.file_type().is_symlink(),"OneDrive index is not an ordinary file");true},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
        Err(e)=>return Err(e.into()),
    };
    if od_exists {
        let db=crate::db_recovery::open_read_only(&od_db)?;
        db.busy_timeout(Duration::from_millis(500))?;
        anyhow::ensure!(db.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?==0x43534f44
            &&db.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?==2,
            "unexpected OneDrive SQLite authority");
        // Missing/malformed authority or expected tables is protected. Query
        // an actual row in singleton tables; never trust unknown schema as plain.
        anyhow::ensure!(db.query_row("SELECT count(*) FROM authority WHERE singleton=1 AND generation>0",[],|r|r.get::<_,i64>(0))?==1
            &&db.query_row("SELECT count(*) FROM snapshot WHERE singleton=1",[],|r|r.get::<_,i64>(0))?==1
            &&db.query_row("SELECT count(*)>=0 FROM remote_item",[],|r|r.get::<_,bool>(0))?,
            "incomplete OneDrive SQLite authority");
        let encrypted=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM baseline WHERE CASE WHEN NOT ifnull(json_valid(entry),0) THEN 1
             WHEN json_type(entry,'$.stored_codec') NOT IN ('text','null') THEN 1
             ELSE instr(coalesce(json_extract(entry,'$.stored_codec'),''),'crypt')>0 END)",
            [],|r|r.get::<_,bool>(0))?;
        if encrypted{return Ok(true);}
    } else {
        // Sidecars without the main index are unknown state, never no evidence.
        for suffix in ["-wal","-shm","-journal"] {
            if dir.join(format!("{}{suffix}",crate::storage_config::ONEDRIVE_INDEX_NAME)).try_exists()?{
                return Ok(true);
            }
        }
        match fs::File::open(dir.join("onedrive-v1.json")) {
            Ok(file)=>{if onedrive_json_crypt_marker(file)?{return Ok(true);}},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
    }
    for (file, base_table, column, meta_table) in [
        ("wps-sync.db", "wps_base", "data", Some("wps_meta")),
        ("onedrive.db", "baseline", "record", Some("meta")),
        ("google-drive.db", "baseline", "record", None),
        ("direct.db", "direct_files", "entry", Some("meta")),
    ] {
        let path = dir.join(file);
        if path.try_exists()? && index_has_encrypted_files(&path, base_table, column, meta_table)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn index_has_encrypted_files(
    path: &Path,
    base_table: &str,
    column: &str,
    meta_table: Option<&str>,
) -> rusqlite::Result<bool> {
    let db = crate::db_recovery::open_read_only(path)?;
    db.busy_timeout(Duration::from_millis(500))?;
    let exists = |sql: &str| db.query_row(&format!("SELECT EXISTS({sql})"), [], |r| r.get::<_, bool>(0));
    let has_table = |name: &str| {
        exists(&format!("SELECT 1 FROM sqlite_master WHERE type='table' AND name='{name}'"))
    };
    if let Some(meta) = meta_table {
        if has_table(meta)? {
            if exists(&format!(
                "SELECT 1 FROM {meta} WHERE (key='has_encrypted_files_v1' AND value<>'0')
                    OR (key='transform_fingerprint' AND value LIKE '%crypt%')"
            ))? {
                return Ok(true);
            }
            // The flag is written when the index opens, so it can miss files
            // encrypted since. Their key is recorded before the first of them:
            // without a key the flag is proof, and large plain indexes stay O(1).
            if exists(&format!("SELECT 1 FROM {meta} WHERE key='has_encrypted_files_v1'"))?
                && !exists(&format!(
                    "SELECT 1 FROM {meta} WHERE key IN ('crypt_key_fingerprint_v1','crypt_key_fingerprint')"
                ))?
            {
                return Ok(false);
            }
        }
    }
    // A row that is not JSON cannot be shown to be plain.
    if has_table(base_table)?
        && exists(&format!(
            "SELECT 1 FROM {base_table} WHERE NOT ifnull(json_valid({column}),0)
                OR {column} LIKE '%\"stored_codec\":\"%crypt%\"%' OR {column} LIKE '%\"stored_codec\": \"%crypt%\"%'"
        ))?
    {
        return Ok(true);
    }
    // Direct records codecs in its one-way and bidirectional ledgers.
    for ledger in ["direct_oneway_transform_v1", "direct_bidirectional_transform_v1"] {
        if has_table(ledger)? && exists(&format!("SELECT 1 FROM {ledger} WHERE codec LIKE '%crypt%'"))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns true when a single-file sync error can safely be isolated (skipping
/// only that item while committing healthy items in the same pass), never
/// masking auth, network, rate-limit, disk-full, or structural failures.
pub fn is_isolatable_local_file_error(error: &anyhow::Error) -> bool {
    for cause in error.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::WouldBlock
            ) || matches!(io.raw_os_error(), Some(5 | 32 | 33))
            {
                return true;
            }
        }
        let lower = cause.to_string().to_ascii_lowercase();
        if lower.contains("sharing violation")
            || lower.contains("used by another process")
            || lower.contains("file changed while reading")
            || lower.contains("changed during scan")
            || lower.contains("changed since scan")
            || lower.contains("changed while staging")
            || lower.contains("os error 32")
            || lower.contains("os error 33")
        {
            return true;
        }
    }
    false
}

/// Persist a non-secret last-known-good copy of the storage config in
/// `state_dir/last-known-good-config.json` only when its content changed.
pub fn save_last_known_good_config(state_dir: &Path, config: &Config) {
    if !state_dir.is_dir() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(config) else {
        return;
    };
    let dest = state_dir.join("last-known-good-config.json");
    if fs::read(&dest).ok().as_deref() == Some(bytes.as_slice()) {
        return;
    }
    let Ok(mut tmp) = tempfile::Builder::new()
        .prefix(".lkg-cfg-")
        .suffix(".tmp")
        .tempfile_in(state_dir)
    else {
        return;
    };
    if tmp.as_file_mut().write_all(&bytes).is_ok() && tmp.as_file().sync_all().is_ok() {
        let _ = tmp.persist(&dest);
    }
}

fn backup_storage_config(
    storage_path: &Path,
    state_dir: Option<&Path>,
    raw_bytes: &[u8],
) -> Result<PathBuf> {
    let tag = unique_backup_tag();
    let backup_path = if let Some(dir) = state_dir.filter(|d| d.is_dir()) {
        dir.join(format!("repaired-config-backup-{tag}.json"))
    } else {
        storage_path.with_extension(format!("json.bak-{tag}"))
    };
    write_verified_unique_backup(&backup_path, raw_bytes)?;
    Ok(backup_path)
}

/// Config backups in `state_dir`, oldest first. Tags are `secs-pid-sequence`
/// numbers: as text, sequence 10 would sort before 9.
pub(crate) fn config_backups(state_dir: &Path) -> Vec<PathBuf> {
    let mut backups: Vec<(Vec<u64>, PathBuf)> = fs::read_dir(state_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let tag = name.to_str()?.strip_prefix("repaired-config-backup-")?.strip_suffix(".json")?;
            Some((tag.split('-').map(|n| n.parse().ok()).collect::<Option<_>>()?, e.path()))
        })
        .collect();
    backups.sort();
    backups.into_iter().map(|(_, path)| path).collect()
}

/// Keep `newest` and the most recent others.
fn prune_old_backups(state_dir: &Path, newest: &Path) {
    let mut backups = config_backups(state_dir);
    backups.retain(|path| path != newest);
    let keep = MAX_STAGING_BACKUP_FILES - 1;
    for old in &backups[..backups.len().saturating_sub(keep)] {
        let _ = fs::remove_file(old);
    }
}

fn write_config_atomic(storage_path: &Path, config: &Config, observed: &[u8]) -> Result<()> {
    config.validate_processor_family()?;
    let parent = storage_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let data = serde_json::to_vec_pretty(config).context("serialize repaired storage config")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".cloudsync-cfg-repair-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .context("create temporary file for repaired storage config")?;
    tmp.as_file_mut().write_all(&data)?;
    tmp.as_file().sync_all()?;
    // Check while the original is still in place: a rejected candidate must
    // not already have replaced it.
    let reread = Config::read(tmp.path()).context("verify repaired storage config")?;
    anyhow::ensure!(
        reread.backend == config.backend
            && reread.processor_family == config.processor_family
            && reread.restic_native_compression == config.restic_native_compression&&reread.restic_repository_format==config.restic_repository_format&&reread.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed
            && reread.options == config.options
            && reread.credentials == config.credentials,
        "repaired storage config readback differs from candidate"
    );
    // A known later configuration change must not be overwritten. This is
    // a pre-publication fence, not an atomic cross-process compare-and-swap.
    // Durable intent and a shared writer lease remain the full solution.
    let mut latest=Vec::new();
    use std::io::Read as _;
    fs::File::open(storage_path)?.take(1024*1024+1).read_to_end(&mut latest)?;
    anyhow::ensure!(latest==observed,"storage config changed before repair publication");
    tmp.persist(storage_path)
        .map_err(|e| e.error)
        .context("atomically replace repaired storage config")?;
    Ok(())
}

fn normalize_bool_str(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some("true"),
        "false" | "0" | "no" | "off" => Some("false"),
        _ => None,
    }
}

/// Inspect and safely auto-repair recoverable option drift in `config`.
///
/// If any repair is made and `persist` is true, backs up the original file
/// bytes before atomically rewriting `storage_path`, and emits a structured
/// `AUTO REPAIR` event (never printing secret values).
pub fn auto_repair_storage_config(
    storage_path: &Path,
    state_dir: Option<&Path>,
    config: &mut Config,
) -> Result<Vec<ConfigRepair>> {
    auto_repair_storage_config_inner(storage_path, state_dir, config, true)
}

pub fn auto_repair_storage_config_inner(
    storage_path: &Path,
    state_dir: Option<&Path>,
    caller_config: &mut Config,
    persist: bool,
) -> Result<Vec<ConfigRepair>> {
    auto_repair_storage_config_impl(storage_path,state_dir,caller_config,persist,true)
}
/// Derive an uncommitted, unreported candidate. Only the actual application
/// owner may authorize external native publication of these metadata changes.
#[doc(hidden)]
pub fn plan_storage_config_repair(storage_path:&Path,state_dir:&Path,config:&Config)->Result<(Config,Vec<ConfigRepair>)>{
    let mut candidate=config.clone();
    let repairs=auto_repair_storage_config_impl(storage_path,Some(state_dir),&mut candidate,false,false)?;
    Ok((candidate,repairs))
}
fn auto_repair_storage_config_impl(storage_path:&Path,state_dir:Option<&Path>,caller_config:&mut Config,persist:bool,report:bool)->Result<Vec<ConfigRepair>>{
    caller_config.validate_processor_family()?;
    // Work on an isolated candidate clone so a failed backup, write, or
    // strict readback never leaves the caller with mutated in-memory state.
    let mut candidate = caller_config.clone();
    let config = &mut candidate;
    let mut repairs = Vec::new();
    let has_encrypted = workspace_has_encrypted_files(state_dir);

    // 1. `transform_rules`: remove empty/whitespace/`[]`; when malformed JSON
    //    and NO encrypted files exist, try partial salvage of valid array
    //    elements first before dropping the whole field (original is backed up).
    if let Some(raw) = config.options.get("transform_rules").cloned() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "[]" {
            config.options.remove("transform_rules");
            repairs.push(ConfigRepair {
                field: "transform_rules".into(),
                action: "removed-empty-rules".into(),
            });
        } else if wps365_sdk::TransformPolicyV2::parse_rules_json(Some(trimmed)).is_err() {
            if !has_encrypted {
                let salvaged = serde_json::from_str::<serde_json::Value>(trimmed)
                    .ok()
                    .and_then(|v| v.as_array().cloned())
                    .map(|arr| {
                        let mut kept = Vec::new();
                        for elem in arr {
                            let one = serde_json::json!([elem]).to_string();
                            if wps365_sdk::TransformPolicyV2::parse_rules_json(Some(&one)).is_ok() {
                                kept.push(elem);
                            }
                        }
                        kept
                    })
                    .unwrap_or_default();
                if !salvaged.is_empty() {
                    let fixed = serde_json::to_string(&salvaged).unwrap_or_default();
                    if wps365_sdk::TransformPolicyV2::parse_rules_json(Some(&fixed)).is_ok() {
                        config.options.insert("transform_rules".into(), fixed);
                        repairs.push(ConfigRepair {
                            field: "transform_rules".into(),
                            action: "salvaged-valid-rules-with-backup".into(),
                        });
                    } else {
                        config.options.remove("transform_rules");
                        repairs.push(ConfigRepair {
                            field: "transform_rules".into(),
                            action: "removed-corrupt-rules-with-backup".into(),
                        });
                    }
                } else {
                    config.options.remove("transform_rules");
                    repairs.push(ConfigRepair {
                        field: "transform_rules".into(),
                        action: "removed-corrupt-rules-with-backup".into(),
                    });
                }
            }
        }
    }

    // 2. `transform_write_levels`: remove corrupt JSON only when unencrypted.
    if let Some(raw) = config.options.get("transform_write_levels").cloned() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "{}" {
            config.options.remove("transform_write_levels");
            repairs.push(ConfigRepair {
                field: "transform_write_levels".into(),
                action: "removed-empty-write-levels".into(),
            });
        } else if wps365_sdk::transform::WriteLevels::from_json(trimmed).is_err() && !has_encrypted {
            config.options.remove("transform_write_levels");
            repairs.push(ConfigRepair {
                field: "transform_write_levels".into(),
                action: "removed-corrupt-write-levels-with-backup".into(),
            });
        }
    }

    // 2b. `transform_compress`: trim/lowercase; remove none/off or corrupt (only when unencrypted).
    if let Some(raw) = config.options.get("transform_compress").cloned() {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "none" | "off" => {
                config.options.remove("transform_compress");
                repairs.push(ConfigRepair {
                    field: "transform_compress".into(),
                    action: "removed-disabled-codec".into(),
                });
            }
            "gzip" | "zstd" => {
                if raw != norm {
                    config.options.insert("transform_compress".into(), norm);
                    repairs.push(ConfigRepair {
                        field: "transform_compress".into(),
                        action: "normalized-codec".into(),
                    });
                }
            }
            _ if !has_encrypted => {
                config.options.remove("transform_compress");
                repairs.push(ConfigRepair {
                    field: "transform_compress".into(),
                    action: "removed-invalid-codec".into(),
                });
            }
            _ => {}
        }
    }

    // 3. `transform_compress_level`: clamp to valid range per codec (zstd 1..=22, gzip/off 1..=9).
    if let Some(raw) = config.options.get("transform_compress_level").cloned() {
        let algo = config
            .options
            .get("transform_compress")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let (min_lvl, max_lvl, fallback) = if algo == "zstd" {
            (1i64, 22i64, 3i64)
        } else {
            (1i64, 9i64, 6i64)
        };
        let fixed = match raw.trim().parse::<i64>() {
            Ok(v) if (min_lvl..=max_lvl).contains(&v) => {
                if raw != v.to_string() {
                    Some(v.to_string())
                } else {
                    None
                }
            }
            Ok(v) => Some(v.clamp(min_lvl, max_lvl).to_string()),
            Err(_) => Some(fallback.to_string()),
        };
        if let Some(next) = fixed {
            config
                .options
                .insert("transform_compress_level".into(), next);
            repairs.push(ConfigRepair {
                field: "transform_compress_level".into(),
                action: "clamped-to-valid-range".into(),
            });
        }
    }

    // 4. `check_seconds`: trim/parse/clamp to 10..=86400.
    if let Some(raw) = config.options.get("check_seconds").cloned() {
        let fixed = match raw.trim().parse::<u64>() {
            Ok(v) if (10..=86_400).contains(&v) => {
                if raw != v.to_string() {
                    Some(v.to_string())
                } else {
                    None
                }
            }
            Ok(v) => Some(v.clamp(10, 86_400).to_string()),
            Err(_) => Some("60".to_owned()),
        };
        if let Some(next) = fixed {
            config.options.insert("check_seconds".into(), next);
            repairs.push(ConfigRepair {
                field: "check_seconds".into(),
                action: "normalized-interval".into(),
            });
        }
    }

    // 5. `conflict_policy`: normalize to copy|latest|local|remote.
    if let Some(raw) = config.options.get("conflict_policy").cloned() {
        let norm = raw.trim().to_ascii_lowercase();
        let next = if matches!(norm.as_str(), "copy" | "latest" | "local" | "remote") {
            norm
        } else {
            "copy".to_owned()
        };
        if raw != next {
            config.options.insert("conflict_policy".into(), next);
            repairs.push(ConfigRepair {
                field: "conflict_policy".into(),
                action: "reset-to-valid-policy".into(),
            });
        }
    }

    // 6. `thumbnail_policy`: normalize to local|cloud_first|local_first.
    if let Some(raw) = config.options.get("thumbnail_policy").cloned() {
        let norm = raw.trim().to_ascii_lowercase();
        let next = match norm.as_str() {
            "local" | "cloud_first" | "local_first" => norm,
            "cloud" | "cloud-first" => "cloud_first".to_owned(),
            "local-first" => "local_first".to_owned(),
            _ => "local".to_owned(),
        };
        if raw != next {
            config.options.insert("thumbnail_policy".into(), next);
            repairs.push(ConfigRepair {
                field: "thumbnail_policy".into(),
                action: "normalized-thumbnail-policy".into(),
            });
        }
    }

    // 6b. `cloud_thumbnail_preferred`: normalize or remove invalid legacy bool alias.
    if let Some(raw) = config.options.get("cloud_thumbnail_preferred").cloned() {
        match normalize_bool_str(&raw) {
            Some(norm) => {
                if raw != norm {
                    config
                        .options
                        .insert("cloud_thumbnail_preferred".into(), norm.into());
                    repairs.push(ConfigRepair {
                        field: "cloud_thumbnail_preferred".into(),
                        action: "normalized-boolean".into(),
                    });
                }
            }
            None => {
                config.options.remove("cloud_thumbnail_preferred");
                repairs.push(ConfigRepair {
                    field: "cloud_thumbnail_preferred".into(),
                    action: "removed-invalid-boolean".into(),
                });
            }
        }
    }

    // 7. Boolean options: normalize yes/on/1 & no/off/0, remove malformed non-security flags.
    for key in [
        "cloud_files",
        "delete_remote",
        "delete_local",
        "enable_rapid_upload",
        "transform_encrypt",
        "transform_pack",
        "transform_split",
        "transform_encrypt_names",
    ] {
        let Some(raw) = config.options.get(key).cloned() else {
            continue;
        };
        match normalize_bool_str(&raw) {
            Some(norm) => {
                if raw != norm {
                    config.options.insert(key.into(), norm.into());
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "normalized-boolean".into(),
                    });
                }
            }
            None => {
                if key == "transform_encrypt" && has_encrypted {
                    continue;
                }
                config.options.remove(key);
                repairs.push(ConfigRepair {
                    field: key.into(),
                    action: "removed-invalid-boolean".into(),
                });
            }
        }
    }

    // 8. Explicit delete mode keys: normalize whitespace/case for "off", remove
    //    empty/whitespace-only keys, remove redundant legacy bool when explicit
    //    mode is present (prevents ambiguity error), and conservatively fill a
    //    missing sibling legacy bool with "false" so we never accidentally
    //    enable deletions.
    for (mode_key, legacy_key) in [
        ("delete_remote_mode", "delete_remote"),
        ("delete_local_mode", "delete_local"),
    ] {
        if let Some(raw) = config.options.get(mode_key).cloned() {
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() {
                config.options.remove(mode_key);
                repairs.push(ConfigRepair {
                    field: mode_key.into(),
                    action: "removed-empty-delete-mode".into(),
                });
                continue;
            }
            if norm == "off" && raw != "off" {
                config.options.insert(mode_key.into(), "off".into());
                repairs.push(ConfigRepair {
                    field: mode_key.into(),
                    action: "normalized-delete-mode".into(),
                });
            }
            if norm == "off" && config.options.remove(legacy_key).is_some() {
                repairs.push(ConfigRepair {
                    field: legacy_key.into(),
                    action: "removed-redundant-legacy-flag".into(),
                });
            }
        }
    }
    let has_remote_mode = config.options.contains_key("delete_remote_mode");
    let has_local_mode = config.options.contains_key("delete_local_mode");
    if has_remote_mode || has_local_mode {
        if !has_remote_mode && !config.options.contains_key("delete_remote") {
            config.options.insert("delete_remote".into(), "false".into());
            repairs.push(ConfigRepair {
                field: "delete_remote".into(),
                action: "filled-conservative-false".into(),
            });
        }
        if !has_local_mode && !config.options.contains_key("delete_local") {
            config.options.insert("delete_local".into(), "false".into());
            repairs.push(ConfigRepair {
                field: "delete_local".into(),
                action: "filled-conservative-false".into(),
            });
        }
    }

    // 9. WPS options: normalize scope (never expand empty `folders` to whole
    //    `drive`), trim/dedupe `folders`, trim endpoint base URLs, and normalize
    //    optional recovery boolean flags.
    if config.backend == "wps" {
        if let Some(raw) = config.options.get("folders").cloned() {
            let mut seen = std::collections::HashSet::new();
            let cleaned = raw
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter(|t| seen.insert((*t).to_owned()))
                .collect::<Vec<_>>()
                .join(",");
            if cleaned != raw {
                if cleaned.is_empty() {
                    config.options.remove("folders");
                } else {
                    config.options.insert("folders".into(), cleaned);
                }
                repairs.push(ConfigRepair {
                    field: "folders".into(),
                    action: "normalized-folders-list".into(),
                });
            }
        }
        for key in ["drive_base", "account_base", "plus_base"] {
            if let Some(raw) = config.options.get(key).cloned() {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    config.options.remove(key);
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "removed-empty-base-url".into(),
                    });
                } else if trimmed != raw {
                    config.options.insert(key.into(), trimmed.to_owned());
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "trimmed-whitespace".into(),
                    });
                }
            }
        }
        for key in ["track_original_recovery", "restore_returned_original"] {
            if let Some(raw) = config.options.get(key).cloned() {
                match normalize_bool_str(&raw) {
                    Some(norm) => {
                        if raw != norm {
                            config.options.insert(key.into(), norm.into());
                            repairs.push(ConfigRepair {
                                field: key.into(),
                                action: "normalized-boolean".into(),
                            });
                        }
                    }
                    None => {
                        config.options.remove(key);
                        repairs.push(ConfigRepair {
                            field: key.into(),
                            action: "removed-invalid-boolean".into(),
                        });
                    }
                }
            }
        }
        if let Some(raw) = config.options.get("scope").cloned() {
            let norm = raw.trim().to_ascii_lowercase();
            let valid_folders = config
                .options
                .get("folders")
                .is_some_and(|f| !f.trim().is_empty());
            let next = match norm.as_str() {
                "drive" | "folders" => norm,
                _ if valid_folders => "folders".to_owned(),
                _ => "drive".to_owned(),
            };
            if raw != next {
                config.options.insert("scope".into(), next);
                repairs.push(ConfigRepair {
                    field: "scope".into(),
                    action: "normalized-scope".into(),
                });
            }
        }
    }

    // 10. Split chunk size (4 MiB multiple in 4..=4096) and threshold >= chunk size.
    let mut chunk_mib: Option<u64> = None;
    if let Some(raw) = config.options.get("transform_split_chunk_mib").cloned() {
        let parsed = raw.trim().parse::<u64>().unwrap_or(64);
        let clamped = parsed.clamp(4, 4096);
        let aligned = ((clamped + 3) / 4) * 4;
        let aligned = aligned.clamp(4, 4096);
        let next = aligned.to_string();
        chunk_mib = Some(aligned);
        if raw != next {
            config
                .options
                .insert("transform_split_chunk_mib".into(), next);
            repairs.push(ConfigRepair {
                field: "transform_split_chunk_mib".into(),
                action: "aligned-to-4mib-multiple".into(),
            });
        }
    }
    if let Some(raw) = config.options.get("transform_split_threshold_mib").cloned() {
        let min_threshold = chunk_mib.unwrap_or(4);
        let parsed = raw.trim().parse::<u64>().unwrap_or(min_threshold);
        let next = parsed.clamp(min_threshold, 1_048_576).to_string();
        if raw != next {
            config
                .options
                .insert("transform_split_threshold_mib".into(), next);
            repairs.push(ConfigRepair {
                field: "transform_split_threshold_mib".into(),
                action: "raised-above-chunk-size".into(),
            });
        }
    }

    // 11. `extension_map`: trim whitespace and drop empty comma tokens.
    if let Some(raw) = config.options.get("extension_map").cloned() {
        let cleaned = raw
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if cleaned != raw {
            if cleaned.is_empty() {
                config.options.remove("extension_map");
            } else {
                config.options.insert("extension_map".into(), cleaned);
            }
            repairs.push(ConfigRepair {
                field: "extension_map".into(),
                action: "normalized-entries".into(),
            });
        }
    }

    // 12. OneDrive options: normalize `account_type`, trim IDs/paths, strip
    //     explicitly known benign cross-backend UI drift keys. NEVER strip
    //     secret/test keys (`access_token`, `refresh_token`, `client_secret`,
    //     `test_endpoint`, `test_token_endpoint`, etc.).
    if config.backend == "onedrive" {
        if let Some(raw) = config.options.get("account_type").cloned() {
            let norm = raw.trim().to_ascii_lowercase();
            let next = if matches!(norm.as_str(), "auto" | "personal" | "business") {
                norm
            } else {
                "auto".to_owned()
            };
            if raw != next {
                config.options.insert("account_type".into(), next);
                repairs.push(ConfigRepair {
                    field: "account_type".into(),
                    action: "normalized-account-type".into(),
                });
            }
        }
        for key in ["drive_id", "tenant", "client_id", "root"] {
            if let Some(raw) = config.options.get(key).cloned() {
                let mut trimmed = raw.trim();
                if key == "root" {
                    trimmed = trimmed.trim_matches('/');
                }
                if trimmed.is_empty() && key != "client_id" && key != "tenant" {
                    config.options.remove(key);
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "removed-empty-option".into(),
                    });
                } else if trimmed != raw {
                    config.options.insert(key.into(), trimmed.to_owned());
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "trimmed-whitespace".into(),
                    });
                }
            }
        }
        for key in [
            "cloud_files",
            "check_seconds",
            "conflict_policy",
            "thumbnail_policy",
            "cloud_thumbnail_preferred",
            "delete_remote",
            "delete_local",
            "delete_remote_mode",
            "delete_local_mode",
            "scope",
            "folders",
            "enable_rapid_upload",
        ] {
            if config.options.remove(key).is_some() {
                repairs.push(ConfigRepair {
                    field: key.into(),
                    action: "removed-cross-backend-ui-option".into(),
                });
            }
        }
    }

    // 13. Google Drive options: trim IDs, strip empty `drive_id`, and strip ONLY
    //     explicitly known benign cross-backend UI drift keys. NEVER strip
    //     secret/test keys (`access_token`, `refresh_token`, `client_secret`, etc.).
    if config.backend == "google-drive" {
        for key in ["root_id", "drive_id"] {
            if let Some(raw) = config.options.get(key).cloned() {
                let trimmed = raw.trim();
                if trimmed.is_empty() && key == "drive_id" {
                    config.options.remove(key);
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "removed-empty-option".into(),
                    });
                } else if trimmed != raw {
                    config.options.insert(key.into(), trimmed.to_owned());
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "trimmed-whitespace".into(),
                    });
                }
            }
        }
        for key in [
            "cloud_files",
            "check_seconds",
            "conflict_policy",
            "thumbnail_policy",
            "cloud_thumbnail_preferred",
            "delete_remote",
            "delete_local",
            "delete_remote_mode",
            "delete_local_mode",
            "scope",
            "folders",
            "enable_rapid_upload",
            "account_type",
        ] {
            if config.options.remove(key).is_some() {
                repairs.push(ConfigRepair {
                    field: key.into(),
                    action: "removed-cross-backend-ui-option".into(),
                });
            }
        }
    }

    // 14. Direct storage backends (S3 / WebDAV / FTP / FTPS / SFTP / Local):
    //     trim surrounding whitespace on endpoints/paths, remove empty `region`
    //     or empty `tls_ca_file` (never remove a non-empty `tls_ca_file`!), and
    //     clamp/normalize S3 multipart tuning & WebDAV HTTP/2/3 flags.
    if matches!(
        config.backend.as_str(),
        "s3" | "webdav" | "ftp" | "ftps" | "sftp" | "local"
    ) {
        for key in ["endpoint", "region", "bucket", "root", "host", "port", "tls_ca_file"] {
            if let Some(raw) = config.options.get(key).cloned() {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    && ((config.backend == "s3" && key == "region") || key == "tls_ca_file")
                {
                    config.options.remove(key);
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "removed-empty-option".into(),
                    });
                } else if trimmed != raw {
                    config.options.insert(key.into(), trimmed.to_owned());
                    repairs.push(ConfigRepair {
                        field: key.into(),
                        action: "trimmed-whitespace".into(),
                    });
                }
            }
        }
        if config.backend == "s3" {
            // Bug C fix: clamp `multipart_part_mib` to 5..=512 (matching
            // `remote_store::Multipart::from_options`) and enforce
            // `part_mib * concurrency <= 1024`.
            for (key, min_v, max_v) in [
                ("multipart_part_mib", 5u64, 512u64),
                ("multipart_concurrency", 1u64, 16u64),
            ] {
                if let Some(raw) = config.options.get(key).cloned() {
                    match raw.trim().parse::<u64>() {
                        Ok(v) => {
                            let next = v.clamp(min_v, max_v).to_string();
                            if raw != next {
                                config.options.insert(key.into(), next);
                                repairs.push(ConfigRepair {
                                    field: key.into(),
                                    action: "clamped-to-valid-range".into(),
                                });
                            }
                        }
                        Err(_) => {
                            config.options.remove(key);
                            repairs.push(ConfigRepair {
                                field: key.into(),
                                action: "removed-invalid-integer".into(),
                            });
                        }
                    }
                }
            }
            if let (Some(part_s), Some(conc_s)) = (
                config.options.get("multipart_part_mib").cloned(),
                config.options.get("multipart_concurrency").cloned(),
            ) {
                if let (Ok(part), Ok(conc)) = (part_s.parse::<u64>(), conc_s.parse::<u64>()) {
                    if part > 0 && part.saturating_mul(conc) > 1024 {
                        let max_conc = (1024 / part).max(1);
                        config
                            .options
                            .insert("multipart_concurrency".into(), max_conc.to_string());
                        repairs.push(ConfigRepair {
                            field: "multipart_concurrency".into(),
                            action: "clamped-memory-budget".into(),
                        });
                    }
                }
            }
        }
        if config.backend == "webdav" {
            for key in ["http2", "http3"] {
                if let Some(raw) = config.options.get(key).cloned() {
                    match normalize_bool_str(&raw) {
                        Some(norm) => {
                            if raw != norm {
                                config.options.insert(key.into(), norm.into());
                                repairs.push(ConfigRepair {
                                    field: key.into(),
                                    action: "normalized-boolean".into(),
                                });
                            }
                        }
                        None => {
                            config.options.remove(key);
                            repairs.push(ConfigRepair {
                                field: key.into(),
                                action: "removed-invalid-boolean".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    candidate.validate_processor_family()?;
    if !repairs.is_empty() {
        if persist && storage_path.exists() {
            use std::io::Read;
            let mut raw_bytes = Vec::new();
            fs::File::open(storage_path)
                .with_context(|| format!("open original config for backup: {}", storage_path.display()))?
                .take(1024 * 1024 + 1)
                .read_to_end(&mut raw_bytes)
                .with_context(|| format!("read original config for backup: {}", storage_path.display()))?;
            anyhow::ensure!(
                raw_bytes.len() <= 1024 * 1024,
                "original storage config exceeds 1 MiB backup limit"
            );
            // The observed source must explicitly belong to the same family,
            // including during narrowly permitted malformed option salvage.
            let raw=raw_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw_bytes);
            let original:serde_json::Value=serde_json::from_slice(raw)?;
            let observed_family:crate::processor_family::ProcessorFamily=serde_json::from_value(
                original.get("processor_family").context("repair source has no explicit processor family")?.clone())?;
            anyhow::ensure!(observed_family==caller_config.processor_family,
                "repair source processor family differs from caller");
            if let Ok(before)=serde_json::from_value::<Config>(original){
                anyhow::ensure!(before.backend==caller_config.backend
                    &&before.options==caller_config.options&&before.credentials==caller_config.credentials
                    &&before.restic_native_compression==caller_config.restic_native_compression&&before.restic_repository_format==caller_config.restic_repository_format&&before.cloudsync_checksum_compatibility_seed==caller_config.cloudsync_checksum_compatibility_seed,
                    "storage config changed after caller read");
            }
            let backup = backup_storage_config(storage_path, state_dir, &raw_bytes)?;
            write_config_atomic(storage_path, &candidate, &raw_bytes)?;
            if let Some(dir) = state_dir.filter(|d| d.is_dir()) {
                prune_old_backups(dir, &backup);
            }
        }
        *caller_config = candidate;
        if report {
        let fields = repairs
            .iter()
            .map(|r| format!("{}={}", r.field, r.action))
            .collect::<Vec<_>>()
            .join(",");
        eprintln!(
            "CloudSync auto-repaired {} configuration option(s) ({}): {}",
            repairs.len(),
            caller_config.backend,
            fields
        );
        sync_protocol::emit_auto_repair("config-options", "repaired", true, &fields);
        }
    }

    Ok(repairs)
}

/// Fixed cross-driver runtime error classification used by [`AutoRepair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    TransientLocalLockOrRace,
    NetworkOrTransport,
    RateLimitOrService,
    TransientRemoteNotFound,
    AuthExpired,
    StaleRemoteCursor,
    IndexBusyOrDiskStaging,
    MultipartOrUploadContention,
    UploadCommitPending,
    ConfigOrTransformDrift,
    CloudProviderOrShellDrift,
    HoldUserAction,
}

impl ErrorKind {
    pub const fn key(self) -> &'static str {
        match self {
            Self::TransientLocalLockOrRace => "transient-local-lock",
            Self::NetworkOrTransport => "network-transport",
            Self::RateLimitOrService => "rate-limit-service",
            Self::TransientRemoteNotFound => "transient-remote-not-found",
            Self::AuthExpired => "auth-expired",
            Self::StaleRemoteCursor => "stale-remote-cursor",
            Self::IndexBusyOrDiskStaging => "index-busy-disk",
            Self::MultipartOrUploadContention => "multipart-contention",
            Self::UploadCommitPending => "upload-commit-pending",
            Self::ConfigOrTransformDrift => "config-transform-drift",
            Self::CloudProviderOrShellDrift => "cloud-provider-drift",
            Self::HoldUserAction => "hold-user-action",
        }
    }
}

/// Returns true when a sync error represents a transient remote, network, or
/// service outage that should be classified as `"offline"` after bounded
/// automatic retries are exhausted.
pub fn is_offline_sync_error(error: &anyhow::Error) -> bool {
    matches!(
        classify_error(error),
        ErrorKind::NetworkOrTransport
            | ErrorKind::RateLimitOrService
            | ErrorKind::TransientRemoteNotFound
    )
}

/// Action returned by [`AutoRepair::classify_and_plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairDecision {
    /// Retry immediately after waiting `delay` (bounded transient local race,
    /// token refresh, cursor reset, SQLite busy wait, or config reload).
    RetryAfter { kind: ErrorKind, delay: Duration },
    /// Apply concurrency step-down and wait for the normal backoff schedule.
    BackoffWithPressure { kind: ErrorKind },
    /// Do not auto-mutate or retry tightly; surface the error cleanly to user.
    Escalate { kind: ErrorKind },
}

/// Permission to run a fast retry, separate from the diagnostic error kind.
/// A durable transition may have submitted a write even if its error looks
/// transient. Its owner must retain and reconcile the existing evidence on the
/// ordinary recovery schedule; a generic retry must never dispatch it twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryOperationClass {
    /// The actual operation is a remote read/observation, not a publication,
    /// lock acquisition, restore, delete, or change to a remote reference.
    ReadOnlyObservation,
    /// Potentially mutating work, including recovery of a durable publication
    /// and protected local projection. No automatic fast replay is authorized.
    DurableMutationOrRecovery,
}

/// Classify an error from any storage driver without leaking provider secrets.
pub fn classify_error(error: &anyhow::Error) -> ErrorKind {
    // Hard security/integrity holds ALWAYS escalate immediately.
    if error
        .downcast_ref::<crate::storage_config::SftpHostIdentityError>()
        .is_some()
        || crate::content_key_check::is_mismatch(error)
    {
        return ErrorKind::HoldUserAction;
    }

    let mut has_timeout_or_net = false;
    let mut has_401 = false;
    let mut has_403 = false;
    let mut has_404 = false;
    let mut has_409 = false;
    let mut has_410 = false;
    let mut has_429_or_5xx = false;
    let mut has_sqlite_busy = false;
    let mut has_disk_full = false;
    let mut has_local_lock = false;

    for cause in error.chain() {
        // Permanent scope/folder resolution failures MUST hold for user action
        // and never masquerade as a transient 404.
        if cause
            .downcast_ref::<wps365_sdk::client::FolderResolutionError>()
            .is_some()
        {
            return ErrorKind::HoldUserAction;
        }
        if let Some(api) = cause.downcast_ref::<wps365_sdk::client::ApiError>() {
            match api.status {
                401 => has_401 = true,
                403 => has_403 = true,
                404 => has_404 = true,
                409 => has_409 = true,
                410 => has_410 = true,
                429 | 500..=599 => has_429_or_5xx = true,
                _ => {}
            }
            if matches!(
                api.result.as_str(),
                "TokenInvalid"
                    | "InvalidWpssid"
                    | "PopTokenInvalid"
                    | "userNotLogin"
                    | "SessionIDNotExist"
                    | "InvalidGrant"
                    | "TokenExpired"
            ) {
                has_401 = true;
            }
        }
        if let Some(fault) = cause.downcast_ref::<wps365_sdk::client::UploadFault>() {
            return match fault.reason {
                "file-type-denied" => ErrorKind::HoldUserAction,
                "permission-denied" => ErrorKind::HoldUserAction,
                "sign-in" => ErrorKind::AuthExpired,
                "rate-limited" | "service-unavailable" => ErrorKind::RateLimitOrService,
                _ => match fault.stage {
                    "upload-commit" => ErrorKind::UploadCommitPending,
                    "part-ticket" | "part-send" | "block-init" | "merge-ticket" | "merge-send" => {
                        ErrorKind::MultipartOrUploadContention
                    }
                    _ => ErrorKind::NetworkOrTransport,
                },
            };
        }
        if let Some(store) = cause.downcast_ref::<opendal::Error>() {
            if store.kind() == opendal::ErrorKind::RateLimited {
                return ErrorKind::RateLimitOrService;
            }
            if store.kind() == opendal::ErrorKind::NotFound {
                has_404 = true;
            }
            has_timeout_or_net |= store.is_temporary();
        }
        if let Some(req) = cause.downcast_ref::<reqwest::Error>() {
            if req.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                has_404 = true;
            }
            if req.is_timeout() || req.is_connect() || req.is_request() || req.is_body() {
                has_timeout_or_net = true;
            }
        }
        if let Some(sq) = cause.downcast_ref::<rusqlite::Error>() {
            if let rusqlite::Error::SqliteFailure(e, _) = sq {
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) {
                    has_sqlite_busy = true;
                }
            }
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if cfg!(windows) && matches!(io.raw_os_error(), Some(225 | 226)) {
                return ErrorKind::HoldUserAction;
            }
            if cfg!(windows) && matches!(io.raw_os_error(), Some(32 | 33)) {
                has_local_lock = true;
            }
            if cfg!(windows) && io.raw_os_error() == Some(112) {
                has_disk_full = true;
            }
            if io.kind() == std::io::ErrorKind::WouldBlock {
                has_local_lock = true;
            }
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::BrokenPipe
            ) {
                has_timeout_or_net = true;
            }
        }

        let msg = cause.to_string().to_ascii_lowercase();
        // Hard holds checked before fuzzy recovery categories.
        if msg.contains("encryption key changed")
            || msg.contains("cannot change encryption key")
            || msg.contains("host identity")
            || msg.contains("host key")
            || msg.contains("sftp_direct_confinement_unavailable")
            || msg.contains("-2146762487")
            || msg.contains("-2146762481")
            || msg.contains("certificate trust")
            || msg.contains("certificate verify failed")
            || msg.contains("invalid certificate")
            || msg.contains("unknown issuer")
            || msg.contains("untrusted root")
            || msg.contains("webdav_move_unresolved")
            || msg.contains("s3_publication_unresolved")
            || msg.contains("recursive remote directory deletion")
            || msg.contains("recursive local directory deletion")
            || msg.contains("directory conflict relocation")
            || msg.contains("state belongs to")
            || msg.contains("local root does not match")
            || msg.contains("different account or folder selection")
            || msg.contains("different account, folder or local root")
            || msg.contains("selection-parent-missing")
            || msg.contains("selection-not-folder")
            || msg.contains("selection-group-mismatch")
            || msg.contains("scope-unavailable")
            || msg.contains("bucket does not exist")
            || msg.contains("nosuchbucket")
            || msg.contains("invalid_root")
            || msg.contains("reserved local metadata name")
            || msg.contains("database disk image is malformed")
            || msg.contains("file is not a database")
            || (msg.contains("quota exceeded") && !msg.contains("rate"))
            || msg.contains("storage quota exceeded")
            || msg.contains("disk quota")
            || msg.contains("insufficient storage")
            || msg.contains("storage full")
            || msg.contains("http 507")
            || msg.contains("status 507")
            || msg.contains("file-type-denied")
            || msg.contains("upload-type-denied")
            || msg.contains("tracked directory was replaced")
        {
            return ErrorKind::HoldUserAction;
        }
        if msg.contains("unconfirmed wps upload")
            || msg.contains("preserve pending revision")
            || msg.contains("reconciliation-required")
        {
            return ErrorKind::UploadCommitPending;
        }
        if msg.contains("resyncrequired")
            || msg.contains("invalid startpagetoken")
            || msg.contains("syncstatenotfound")
            || msg.contains("sync state not found")
            || msg.contains("delta token expired")
            || msg.contains("delta token")
            || msg.contains("page token")
            || msg.contains("change token")
            || msg.contains("invalid_token")
            || msg.contains("http 410")
            || msg.contains("status 410")
        {
            has_410 = true;
        }
        if msg.contains("invalid_grant")
            || msg.contains("tokeninvalid")
            || msg.contains("invalidwpssid")
            || msg.contains("poptokeninvalid")
            || msg.contains("usernotlogin")
            || msg.contains("sessionidnotexist")
            || msg.contains("expiredtoken")
            || msg.contains("token has expired")
            || msg.contains("token expired")
            || msg.contains("unauthenticated")
            || msg.contains("authentication required")
            || msg.contains("login required")
            || msg.contains("sign-in")
            || msg.contains("unauthorized")
            || msg.contains("http 401")
            || msg.contains("status 401")
            || msg.contains("returned 401")
            || msg.contains("session account no longer verified")
            || msg.contains("re-login")
        {
            has_401 = true;
        }
        if msg.contains("database is locked")
            || msg.contains("database is busy")
            || msg.contains("database table is locked")
            || msg.contains("sqlite_busy")
            || msg.contains("sqlite_locked")
            || msg.contains("disk i/o error")
        {
            has_sqlite_busy = true;
        }
        if msg.contains("no space left") || msg.contains("disk full") || msg.contains("not enough space") {
            has_disk_full = true;
        }
        if msg.contains("file changed while")
            || msg.contains("changed since scan")
            || msg.contains("changed during scan")
            || msg.contains("changed while staging")
            || msg.contains("appeared since scan")
            || msg.contains("appeared before placeholder")
            || msg.contains("changed before marking it in sync")
            || msg.contains("file vanished")
            || msg.contains("disappeared")
            || msg.contains("sharing violation")
            || msg.contains("lock violation")
            || msg.contains("resource temporarily unavailable")
            || msg.contains("being used by another process")
            || msg.contains("used by another process")
            || msg.contains("parentchanged")
            || msg.contains("namealreadyexists")
            || msg.contains("os error 32")
            || msg.contains("os error 33")
        {
            has_local_lock = true;
        }
        if msg.contains("too many requests")
            || msg.contains("rate limit")
            || msg.contains("ratelimitexceeded")
            || msg.contains("userratelimitexceeded")
            || msg.contains("service unavailable")
            || msg.contains("internal server error")
            || msg.contains("bad gateway")
            || msg.contains("backenderror")
            || msg.contains("slowdown")
            || msg.contains("throttl")
            || msg.contains("http 429")
            || msg.contains("status 429")
            || msg.contains("http 500")
            || msg.contains("status 500")
            || msg.contains("http 502")
            || msg.contains("status 502")
            || msg.contains("http 503")
            || msg.contains("status 503")
            || msg.contains("http 504")
            || msg.contains("status 504")
        {
            has_429_or_5xx = true;
        }
        if msg.contains("timed out")
            || msg.contains("timeout")
            || msg.contains("request timeout")
            || msg.contains("gateway timeout")
            || msg.contains("connection reset")
            || msg.contains("connection refused")
            || msg.contains("connection closed")
            || msg.contains("unexpected eof")
            || msg.contains("error sending request")
            || msg.contains("channel closed")
            || msg.contains("tls handshake")
            || msg.contains("broken pipe")
            || msg.contains("network")
            || msg.contains("dns error")
            || msg.contains("http 408")
            || msg.contains("status 408")
            || msg.contains("os error 10053")
            || msg.contains("os error 10054")
            || msg.contains("os error 10060")
            || msg.contains("os error 10061")
            || msg.contains("os error 11001")
            || msg.contains("epipe")
            || msg.contains("econnreset")
            || msg.contains("etimedout")
            || msg.contains("peer reset")
            || msg.contains("session closed")
        {
            has_timeout_or_net = true;
        }
        if msg.contains("options-invalid")
            || msg.contains("transform_rules")
            || msg.contains("transform_write_levels")
            || msg.contains("transform_compress")
            || msg.contains("transform_split")
            || msg.contains("policy.reload")
            || msg.contains("missing wps credential")
            || msg.contains("transform codec")
            || msg.contains("must be true or false")
            || msg.contains("must be between")
            || msg.contains("must be copy, latest")
            || msg.contains("check_seconds")
            || msg.contains("thumbnail policy")
            || msg.contains("account_type")
            || msg.contains("extension_map")
        {
            return ErrorKind::ConfigOrTransformDrift;
        }
        if msg.contains("placeholder")
            || msg.contains("cloud filter")
            || msg.contains("cfapi")
            || msg.contains("sync root")
            || msg.contains("not a cloud file")
            || msg.contains("0x800701")
        {
            return ErrorKind::CloudProviderOrShellDrift;
        }
        if msg.contains("part-send")
            || msg.contains("part-ticket")
            || msg.contains("multipart")
            || msg.contains("upload session")
            || msg.contains("precondition failed")
            || msg.contains("conditionnotmatch")
            || msg.contains("etag")
            || msg.contains("http 409")
            || msg.contains("status 409")
            || msg.contains("http 412")
            || msg.contains("status 412")
            || msg.contains("http 423")
            || msg.contains("status 423")
        {
            has_409 = true;
        }
        if msg.contains("forbidden") || msg.contains("access denied") || msg.contains("http 403") {
            has_403 = true;
        }
        if msg.contains("http 404")
            || msg.contains("status 404")
            || msg.contains("404 not found")
            || msg.contains("api-error-404")
        {
            has_404 = true;
        }
    }

    if has_local_lock {
        ErrorKind::TransientLocalLockOrRace
    } else if has_sqlite_busy || has_disk_full {
        ErrorKind::IndexBusyOrDiskStaging
    } else if has_410 {
        ErrorKind::StaleRemoteCursor
    } else if has_401 {
        ErrorKind::AuthExpired
    } else if has_409 {
        ErrorKind::MultipartOrUploadContention
    } else if has_429_or_5xx {
        ErrorKind::RateLimitOrService
    } else if has_timeout_or_net {
        ErrorKind::NetworkOrTransport
    } else if has_403 {
        ErrorKind::HoldUserAction
    } else if has_404 {
        ErrorKind::TransientRemoteNotFound
    } else {
        ErrorKind::HoldUserAction
    }
}

struct BudgetState {
    count: u32,
    window_start: Instant,
}

/// Per-daemon bounded auto-repair state machine with circuit breakers.
pub struct AutoRepair {
    backend: String,
    budgets: HashMap<ErrorKind, BudgetState>,
}

impl AutoRepair {
    pub fn new(backend: impl Into<String>, _state_dir: PathBuf) -> Self {
        Self {
            backend: backend.into(),
            budgets: HashMap::new(),
        }
    }

    /// Reset transient recovery budgets after a successful sync pass.
    pub fn record_ok(&mut self) {
        self.budgets.remove(&ErrorKind::TransientLocalLockOrRace);
        self.budgets.remove(&ErrorKind::IndexBusyOrDiskStaging);
        self.budgets.remove(&ErrorKind::MultipartOrUploadContention);
        self.budgets.remove(&ErrorKind::UploadCommitPending);
        self.budgets.remove(&ErrorKind::ConfigOrTransformDrift);
        self.budgets.remove(&ErrorKind::RateLimitOrService);
        self.budgets.remove(&ErrorKind::NetworkOrTransport);
        self.budgets.remove(&ErrorKind::TransientRemoteNotFound);
    }

    fn take_budget(&mut self, kind: ErrorKind, max: u32, window: Duration) -> Option<u32> {
        let now = Instant::now();
        let entry = self.budgets.entry(kind).or_insert(BudgetState {
            count: 0,
            window_start: now,
        });
        if now.duration_since(entry.window_start) >= window {
            entry.count = 0;
            entry.window_start = now;
        }
        if entry.count >= max {
            return None;
        }
        entry.count += 1;
        Some(entry.count)
    }

    /// Classify `error`, apply safe local side-effects (concurrency pressure or
    /// orphaned staging cleanup), emit a redacted `AUTO REPAIR` event when an
    /// automatic strategy runs, and return the bounded [`RepairDecision`].
    pub fn plan(&mut self, error: &anyhow::Error) -> RepairDecision {
        self.plan_classified(classify_error(error))
    }

    /// Run one correctly scoped operation. Only an explicitly read-only
    /// observation may consume the existing quick-retry budget, and evidence
    /// of a pending upload still stops that generic loop. The caller controls
    /// cancellation and waiting; successful passes retain their existing
    /// whole-pass `record_ok` boundary. Durable work returns its original
    /// outcome after exactly one attempt, without pressure or retry events.
    pub fn run_qualified_operation<T>(
        &mut self,
        class: RetryOperationClass,
        mut run: impl FnMut() -> Result<T>,
        mut should_stop: impl FnMut() -> bool,
        mut wait: impl FnMut(Duration),
    ) -> Result<T> {
        let mut outcome = run();
        if class != RetryOperationClass::ReadOnlyObservation {
            return outcome;
        }
        let mut retries = 0;
        while let Err(ref error) = outcome {
            if retries >= 3 || should_stop() {
                break;
            }
            let kind = classify_error(error);
            if kind == ErrorKind::UploadCommitPending {
                break;
            }
            match self.plan_classified(kind) {
                RepairDecision::RetryAfter { delay, .. } => {
                    retries += 1;
                    wait(delay);
                    if should_stop() {
                        break;
                    }
                    outcome = run();
                }
                RepairDecision::BackoffWithPressure { .. } | RepairDecision::Escalate { .. } => break,
            }
        }
        outcome
    }

    fn plan_classified(&mut self, kind: ErrorKind) -> RepairDecision {
        match kind {
            ErrorKind::TransientLocalLockOrRace => {
                if let Some(attempt) = self.take_budget(kind, 3, Duration::from_secs(60)) {
                    let delay = Duration::from_millis(450u64 * (1u64 << (attempt - 1)));
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "retry-transient-lock",
                        true,
                        &format!("{}: attempt {attempt}/3", self.backend),
                    );
                    RepairDecision::RetryAfter { kind, delay }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::AuthExpired => {
                if let Some(attempt) = self.take_budget(kind, 2, Duration::from_secs(1800)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "refresh-session",
                        true,
                        &format!("{}: attempt {attempt}/2", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(500),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::StaleRemoteCursor => {
                if let Some(attempt) = self.take_budget(kind, 2, Duration::from_secs(900)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "reset-delta-cursor",
                        true,
                        &format!("{}: attempt {attempt}/2", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(300),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::IndexBusyOrDiskStaging => {
                if let Some(attempt) = self.take_budget(kind, 2, Duration::from_secs(120)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "wait-sqlite-busy",
                        true,
                        &format!("{}: attempt {attempt}/2", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(750),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::MultipartOrUploadContention => {
                crate::transfer::backoff::pressure(crate::transfer::backoff::Axis::Parts, 1);
                if let Some(attempt) = self.take_budget(kind, 2, Duration::from_secs(120)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "step-down-part-concurrency-retry",
                        true,
                        &format!("{}: attempt {attempt}/2", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(900 * u64::from(attempt)),
                    }
                } else {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "step-down-part-concurrency",
                        true,
                        &self.backend,
                    );
                    RepairDecision::BackoffWithPressure { kind }
                }
            }
            ErrorKind::RateLimitOrService => {
                crate::transfer::backoff::pressure(crate::transfer::backoff::Axis::Files, 1);
                if let Some(attempt) = self.take_budget(kind, 3, Duration::from_secs(120)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "step-down-file-concurrency-retry",
                        true,
                        &format!("{}: attempt {attempt}/3", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(1500u64 << (attempt - 1)),
                    }
                } else {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "step-down-file-concurrency",
                        true,
                        &self.backend,
                    );
                    RepairDecision::BackoffWithPressure { kind }
                }
            }
            ErrorKind::NetworkOrTransport => {
                crate::transfer::backoff::pressure(crate::transfer::backoff::Axis::Files, 1);
                if let Some(attempt) = self.take_budget(kind, 3, Duration::from_secs(120)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "network-quick-retry",
                        true,
                        &format!("{}: attempt {attempt}/3", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(1000u64 << (attempt - 1)),
                    }
                } else {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "backoff-network-retry",
                        true,
                        &self.backend,
                    );
                    RepairDecision::BackoffWithPressure { kind }
                }
            }
            ErrorKind::TransientRemoteNotFound => {
                crate::transfer::backoff::pressure(crate::transfer::backoff::Axis::Files, 1);
                if let Some(attempt) = self.take_budget(kind, 3, Duration::from_secs(120)) {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "retry-transient-remote-not-found",
                        true,
                        &format!("{}: attempt {attempt}/3", self.backend),
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(1000u64 << (attempt - 1)),
                    }
                } else {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "backoff-transient-remote-not-found",
                        true,
                        &self.backend,
                    );
                    RepairDecision::BackoffWithPressure { kind }
                }
            }
            ErrorKind::UploadCommitPending => {
                if self.take_budget(kind, 1, Duration::from_secs(300)).is_some() {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "verify-pending-upload",
                        true,
                        &self.backend,
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_secs(1),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::ConfigOrTransformDrift => {
                if self.take_budget(kind, 1, Duration::from_secs(120)).is_some() {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "reload-transform-policy",
                        true,
                        &self.backend,
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(250),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::CloudProviderOrShellDrift => {
                if self.take_budget(kind, 1, Duration::from_secs(300)).is_some() {
                    sync_protocol::emit_auto_repair(
                        kind.key(),
                        "refresh-shell-state",
                        true,
                        &self.backend,
                    );
                    RepairDecision::RetryAfter {
                        kind,
                        delay: Duration::from_millis(500),
                    }
                } else {
                    RepairDecision::Escalate { kind }
                }
            }
            ErrorKind::HoldUserAction => RepairDecision::Escalate { kind },
        }
    }
}

/// Back up and remove a stale cached auth/session file ONLY when called by an
/// auto-login capable startup repair path (e.g., WPS with saved auto-login
/// credentials or OneDrive with a configured `refresh_token`).
pub fn backup_and_remove_stale_file(path: &Path, state_dir: Option<&Path>, label: &str) -> bool {
    use std::io::Read;
    if !path.is_file() {
        return false;
    }
    let mut raw = Vec::new();
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    if f.take(16 * 1024 * 1024 + 1).read_to_end(&mut raw).is_err()
        || raw.len() > 16 * 1024 * 1024
    {
        return false;
    }
    let tag = unique_backup_tag();
    let backup = if let Some(dir) = state_dir.filter(|d| d.is_dir()) {
        dir.join(format!("{label}.bak-{tag}"))
    } else {
        path.with_extension(format!("bak-{tag}"))
    };
    // Refuse removing the stale file unless the unique backup is synced and verified.
    if write_verified_unique_backup(&backup, &raw).is_err() {
        return false;
    }
    fs::remove_file(path).is_ok()
}

/// Shared bounded startup open-with-repair-and-retry helper for all storage
/// drivers (`WPS`, `OneDrive`, `Google Drive`, `Direct`, `Native`, `Mount`,
/// `Serve`). Fails closed immediately on [`ErrorKind::HoldUserAction`], when
/// `should_stop()` becomes true, or when `repair_fn` declines to retry.
pub fn open_with_repair_retry<T, F, R, S>(
    backend: &str,
    _state_dir: Option<&Path>,
    max_attempts: u32,
    mut should_stop: S,
    mut open_fn: F,
    mut repair_fn: R,
) -> Result<T>
where
    S: FnMut() -> bool,
    F: FnMut(u32) -> Result<T>,
    R: FnMut(ErrorKind, &anyhow::Error, u32) -> bool,
{
    let total = max_attempts.max(1);
    let mut attempt = 1u32;
    loop {
        match open_fn(attempt) {
            Ok(value) => return Ok(value),
            Err(err) => {
                let kind = classify_error(&err);
                if attempt >= total || kind == ErrorKind::HoldUserAction || should_stop() {
                    return Err(err);
                }
                if !repair_fn(kind, &err, attempt) {
                    return Err(err);
                }
                sync_protocol::emit_auto_repair(
                    kind.key(),
                    "startup-retry",
                    true,
                    &format!("{backend}: attempt {attempt}/{total}"),
                );
                let total_delay = Duration::from_millis((600u64 * u64::from(attempt)).min(2500));
                let mut waited = Duration::ZERO;
                while waited < total_delay {
                    if should_stop() {
                        return Err(err);
                    }
                    let slice = (total_delay - waited).min(Duration::from_millis(150));
                    cloudsync_transfer_io::sleep(slice);
                    waited += slice;
                }
                attempt += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::collections::BTreeMap;

    #[test]
    fn qualified_operation_durable_error_does_not_replay_or_consume_retry_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut repair = AutoRepair::new("restic", dir.path().to_path_buf());
        let mut attempts = 0;
        let mut stops = 0;
        let mut delays = Vec::new();
        let error = repair.run_qualified_operation(
            RetryOperationClass::DurableMutationOrRecovery,
            || { attempts += 1; Err::<(), _>(anyhow::anyhow!("HTTP 503 service unavailable")) },
            || { stops += 1; false },
            |delay| delays.push(delay),
        ).unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(stops, 0);
        assert!(delays.is_empty());
        assert_eq!(classify_error(&error), ErrorKind::RateLimitOrService);
        assert!(is_offline_sync_error(&error));
        // A later qualified observation still has its original retry budget.
        let mut reads = 0;
        let value = repair.run_qualified_operation(
            RetryOperationClass::ReadOnlyObservation,
            || { reads += 1; if reads <= 3 { Err(anyhow::anyhow!("HTTP 503 service unavailable")) } else { Ok(7) } },
            || false,
            |delay| delays.push(delay),
        ).unwrap();
        assert_eq!(value, 7);
        assert_eq!(reads, 4);
        assert_eq!(delays, [1500, 3000, 6000].map(Duration::from_millis));
    }

    #[test]
    fn qualified_operation_read_only_pending_evidence_never_replays() {
        let dir = tempfile::tempdir().unwrap();
        let mut repair = AutoRepair::new("restic", dir.path().to_path_buf());
        let mut reads = 0;
        let mut delays = Vec::new();
        let error = repair.run_qualified_operation(
            RetryOperationClass::ReadOnlyObservation,
            || { reads += 1; Err::<(), _>(anyhow::anyhow!("reconciliation-required")) },
            || false,
            |delay| delays.push(delay),
        ).unwrap_err();
        assert_eq!(reads, 1);
        assert!(delays.is_empty());
        assert_eq!(classify_error(&error), ErrorKind::UploadCommitPending);
        assert!(!is_offline_sync_error(&error));
    }

    #[test]
    fn qualified_operation_read_only_404_budget_and_stop_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let mut repair = AutoRepair::new("restic", dir.path().to_path_buf());
        let mut reads = 0;
        let mut delays = Vec::new();
        let error = repair.run_qualified_operation(
            RetryOperationClass::ReadOnlyObservation,
            || { reads += 1; Err::<(), _>(anyhow::anyhow!("HTTP 404 not found")) },
            || false,
            |delay| delays.push(delay),
        ).unwrap_err();
        assert_eq!(reads, 4);
        assert_eq!(delays, [1000, 2000, 4000].map(Duration::from_millis));
        assert_eq!(classify_error(&error), ErrorKind::TransientRemoteNotFound);
        assert!(is_offline_sync_error(&error));
        repair.record_ok();
        let stopped = std::cell::Cell::new(false);
        let mut reads = 0;
        let mut delays = Vec::new();
        let error = repair.run_qualified_operation(
            RetryOperationClass::ReadOnlyObservation,
            || { reads += 1; Err::<(), _>(anyhow::anyhow!("HTTP 404 not found")) },
            || stopped.get(),
            |delay| { delays.push(delay); stopped.set(true); },
        ).unwrap_err();
        assert_eq!(reads, 1);
        assert_eq!(delays, [Duration::from_millis(1000)]);
        assert_eq!(classify_error(&error), ErrorKind::TransientRemoteNotFound);
    }

    #[test]
    fn onedrive_marker_handles_non_ascii_overlap_and_split_marker() {
        use std::io::Cursor;
        const CHUNK: usize = 64 * 1024;
        // Old string slicing began at CHUNK - 64, inside this CJK codepoint.
        let mut bytes = vec![b'a'; CHUNK - 65];
        bytes.extend_from_slice("\u{4e2d}".as_bytes());
        bytes.resize(CHUNK, b'a');
        assert!(!onedrive_json_crypt_marker(Cursor::new(bytes)).unwrap());

        // Retain an ASCII marker split across the boundary and find either
        // supported spelling without depending on UTF-8 decoding.
        for marker in [b"\"stored_codec\":\"zstd+crypt\"".as_slice(),
                       b"\"stored_codec\": \"crypt\"".as_slice()] {
            let mut bytes = vec![b'a'; CHUNK - 5];
            bytes.extend_from_slice(marker);
            assert!(onedrive_json_crypt_marker(Cursor::new(bytes)).unwrap());
        }
        let plain = Cursor::new(b"\"stored_codec\":\"zstd\"");
        assert!(!onedrive_json_crypt_marker(plain).unwrap());
    }

    fn cfg(backend: &str, opts: &[(&str, &str)]) -> Config {
        Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: backend.into(),
            options: opts
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
            credentials: BTreeMap::new(),
        }
    }

    #[test]
    fn repairs_corrupt_transform_rules_only_when_unencrypted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage.json");
        let state = dir.path().join("state");
        fs::create_dir_all(&state).unwrap();

        let mut c = cfg("wps", &[("transform_rules", "not-json")]);
        fs::write(&storage, serde_json::to_vec(&c).unwrap()).unwrap();
        let repairs = auto_repair_storage_config(&storage, Some(&state), &mut c).unwrap();
        assert!(!repairs.is_empty());
        assert!(!c.options.contains_key("transform_rules"));
        assert!(fs::read_dir(&state)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("repaired-config-backup-")));

        // Unused key fingerprint with ZERO encrypted rows must NOT block repairing corrupt rules.
        let db = Connection::open(state.join("wps-sync.db")).unwrap();
        db.execute_batch(
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT NOT NULL);
             INSERT INTO wps_meta VALUES('crypt_key_fingerprint_v1', 'abc123');",
        )
        .unwrap();
        let mut unused_key = cfg("wps", &[("transform_rules", "not-json")]);
        let repairs =
            auto_repair_storage_config_inner(&storage, Some(&state), &mut unused_key, false)
                .unwrap();
        assert!(!repairs.is_empty());
        assert!(!unused_key.options.contains_key("transform_rules"));

        // Actual encrypted row in wps_base MUST fail-closed and block removing rules/encrypt.
        db.execute(
            "INSERT INTO wps_base VALUES('vault/a.bin', '{\"kind\":\"file\",\"stored_codec\":\"zstd+crypt\"}')",
            [],
        )
        .unwrap();
        drop(db);

        let mut protected = cfg(
            "wps",
            &[("transform_rules", "not-json"), ("transform_encrypt", "oops")],
        );
        let repairs =
            auto_repair_storage_config_inner(&storage, Some(&state), &mut protected, false)
                .unwrap();
        assert!(repairs.is_empty());
        assert_eq!(protected.options.get("transform_rules").map(String::as_str), Some("not-json"));
        assert_eq!(protected.options.get("transform_encrypt").map(String::as_str), Some("oops"));
    }

    #[test]
    fn repairs_options_across_drivers() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage.json");
        let mut c = cfg(
            "wps",
            &[
                ("transform_rules", "  []  "),
                ("transform_compress", "gzip"),
                ("transform_compress_level", "22"),
                ("check_seconds", "3"),
                ("conflict_policy", "UNKNOWN"),
                ("thumbnail_policy", "cloud"),
                ("cloud_files", "YES"),
                ("delete_remote_mode", " OFF "),
                ("transform_split_chunk_mib", "5"),
                ("transform_split_threshold_mib", "2"),
                ("extension_map", " exe , , msi "),
            ],
        );
        let repairs = auto_repair_storage_config_inner(&storage, None, &mut c, false).unwrap();
        assert!(repairs.len() >= 10);
        assert!(!c.options.contains_key("transform_rules"));
        assert_eq!(c.options["transform_compress_level"], "9");
        assert_eq!(c.options["check_seconds"], "10");
        assert_eq!(c.options["conflict_policy"], "copy");
        assert_eq!(c.options["thumbnail_policy"], "cloud_first");
        assert_eq!(c.options["cloud_files"], "true");
        assert_eq!(c.options["delete_remote_mode"], "off");
        assert_eq!(c.options["delete_local"], "false");
        assert_eq!(c.options["transform_split_chunk_mib"], "8");
        assert_eq!(c.options["transform_split_threshold_mib"], "8");
        assert_eq!(c.options["extension_map"], "exe,msi");

        let mut od = cfg("onedrive", &[("account_type", "enterprise")]);
        let r = auto_repair_storage_config_inner(&storage, None, &mut od, false).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(od.options["account_type"], "auto");

        // Zstd allows up to 22 (clamps 99 -> 22).
        let mut z = cfg(
            "google-drive",
            &[("transform_compress", "zstd"), ("transform_compress_level", "99")],
        );
        let r = auto_repair_storage_config_inner(&storage, None, &mut z, false).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(z.options["transform_compress_level"], "22");

        // Disabled/removed `transform_compress` must clamp to 1..=9 (matching
        // sdk/rust/src/transform.rs::max_compression_level(Off | Gzip)).
        let mut off = cfg(
            "wps",
            &[("transform_compress", "off"), ("transform_compress_level", "99")],
        );
        let r = auto_repair_storage_config_inner(&storage, None, &mut off, false).unwrap();
        assert_eq!(r.len(), 2);
        assert!(!off.options.contains_key("transform_compress"));
        assert_eq!(off.options["transform_compress_level"], "9");

        let mut omitted = cfg("wps", &[("transform_compress_level", "99")]);
        let r = auto_repair_storage_config_inner(&storage, None, &mut omitted, false).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(omitted.options["transform_compress_level"], "9");
    }

    #[test]
    fn classify_and_circuit_break_all_categories() {
        let dir = tempfile::tempdir().unwrap();
        let mut ar = AutoRepair::new("wps", dir.path().to_path_buf());
        let lock_err = anyhow::anyhow!("local file changed since scan");
        assert!(matches!(ar.plan(&lock_err), RepairDecision::RetryAfter { kind: ErrorKind::TransientLocalLockOrRace, .. }));
        assert!(matches!(ar.plan(&lock_err), RepairDecision::RetryAfter { kind: ErrorKind::TransientLocalLockOrRace, .. }));
        assert!(matches!(ar.plan(&lock_err), RepairDecision::RetryAfter { kind: ErrorKind::TransientLocalLockOrRace, .. }));
        assert!(matches!(ar.plan(&lock_err), RepairDecision::Escalate { kind: ErrorKind::TransientLocalLockOrRace }));
        ar.record_ok();
        assert!(matches!(ar.plan(&lock_err), RepairDecision::RetryAfter { kind: ErrorKind::TransientLocalLockOrRace, .. }));

        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 401 unauthorized")), ErrorKind::AuthExpired);
        assert_eq!(classify_error(&anyhow::anyhow!("resyncRequired: delta token expired")), ErrorKind::StaleRemoteCursor);
        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 429 too many requests")), ErrorKind::RateLimitOrService);
        let store = |kind| opendal::Error::new(kind, "synthetic reply");
        assert_eq!(classify_error(&anyhow::Error::new(store(opendal::ErrorKind::RateLimited).set_temporary()).context("stat")), ErrorKind::RateLimitOrService);
        // The library's own retries mark the last error persistent.
        assert_eq!(classify_error(&store(opendal::ErrorKind::RateLimited).set_persistent().into()), ErrorKind::RateLimitOrService);
        assert_eq!(classify_error(&store(opendal::ErrorKind::Unexpected).set_temporary().into()), ErrorKind::NetworkOrTransport);
        assert_eq!(classify_error(&store(opendal::ErrorKind::Unexpected).into()), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("connection reset by peer")), ErrorKind::NetworkOrTransport);
        assert_eq!(classify_error(&anyhow::anyhow!("database is locked")), ErrorKind::IndexBusyOrDiskStaging);
        assert_eq!(classify_error(&anyhow::anyhow!("part-send failed HTTP 409")), ErrorKind::MultipartOrUploadContention);
        assert_eq!(classify_error(&anyhow::anyhow!("Unconfirmed WPS upload")), ErrorKind::UploadCommitPending);
        assert_eq!(classify_error(&anyhow::anyhow!("options-invalid")), ErrorKind::ConfigOrTransformDrift);
        assert_eq!(classify_error(&anyhow::anyhow!("Cloud Filter placeholder error")), ErrorKind::CloudProviderOrShellDrift);
        assert_eq!(classify_error(&anyhow::anyhow!("encryption key changed while encrypted files exist")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("WEBDAV_MOVE_UNRESOLVED")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("S3_PUBLICATION_UNRESOLVED")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("quota exceeded")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("Secure error: (os error -2146762487)")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("database disk image is malformed")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 507 insufficient storage")), ErrorKind::HoldUserAction);
        assert_eq!(classify_error(&anyhow::anyhow!("userRateLimitExceeded: quota exceeded")), ErrorKind::RateLimitOrService);
        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 408 request timeout")), ErrorKind::NetworkOrTransport);
        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 412 precondition failed etag")), ErrorKind::MultipartOrUploadContention);
        assert_eq!(classify_error(&anyhow::anyhow!("HTTP 423 locked")), ErrorKind::MultipartOrUploadContention);

        // Quick retries precede outer BackoffWithPressure.
        let mut ar2 = AutoRepair::new("direct", dir.path().to_path_buf());
        let err_409 = anyhow::anyhow!("HTTP 409 conflict");
        assert!(matches!(ar2.plan(&err_409), RepairDecision::RetryAfter { .. }));
        assert!(matches!(ar2.plan(&err_409), RepairDecision::RetryAfter { .. }));
        assert!(matches!(ar2.plan(&err_409), RepairDecision::BackoffWithPressure { .. }));
        for err_msg in ["HTTP 429 too many requests", "connection reset by peer"] {
            let err = anyhow::anyhow!(err_msg);
            assert!(matches!(ar2.plan(&err), RepairDecision::RetryAfter { .. }));
            assert!(matches!(ar2.plan(&err), RepairDecision::RetryAfter { .. }));
            assert!(matches!(ar2.plan(&err), RepairDecision::RetryAfter { .. }));
            assert!(matches!(ar2.plan(&err), RepairDecision::BackoffWithPressure { .. }));
        }
    }

    #[test]
    fn offline_sync_errors_retry_three_times_with_exponential_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let cases: Vec<(anyhow::Error, ErrorKind, [u64; 3])> = vec![
            (
                anyhow::Error::new(wps365_sdk::client::ApiError {
                    status: 404,
                    result: "NotFound".into(),
                    message: "temporary route miss".into(),
                }),
                ErrorKind::TransientRemoteNotFound,
                [1000, 2000, 4000],
            ),
            (
                anyhow::anyhow!("HTTP 404 not found"),
                ErrorKind::TransientRemoteNotFound,
                [1000, 2000, 4000],
            ),
            (
                anyhow::anyhow!("HTTP 503 service unavailable"),
                ErrorKind::RateLimitOrService,
                [1500, 3000, 6000],
            ),
            (
                anyhow::anyhow!("HTTP 429 too many requests"),
                ErrorKind::RateLimitOrService,
                [1500, 3000, 6000],
            ),
            (
                anyhow::anyhow!("connection reset"),
                ErrorKind::NetworkOrTransport,
                [1000, 2000, 4000],
            ),
        ];

        for (err, expected_kind, expected_ms) in cases {
            assert_eq!(classify_error(&err), expected_kind);
            assert!(is_offline_sync_error(&err));
            let mut ar = AutoRepair::new("wps", dir.path().to_path_buf());
            for ms in expected_ms {
                assert_eq!(
                    ar.plan(&err),
                    RepairDecision::RetryAfter {
                        kind: expected_kind,
                        delay: Duration::from_millis(ms),
                    }
                );
            }
            assert_eq!(
                ar.plan(&err),
                RepairDecision::BackoffWithPressure {
                    kind: expected_kind
                }
            );
            ar.record_ok();
            assert_eq!(
                ar.plan(&err),
                RepairDecision::RetryAfter {
                    kind: expected_kind,
                    delay: Duration::from_millis(expected_ms[0]),
                }
            );
        }
    }

    #[test]
    fn permanent_and_safety_errors_never_classify_as_transient_404_or_offline() {
        let non_offline: Vec<anyhow::Error> = vec![
            anyhow::anyhow!("HTTP 401 unauthorized"),
            anyhow::anyhow!("HTTP 403 forbidden"),
            anyhow::anyhow!("HTTP 409 conflict"),
            anyhow::anyhow!("HTTP 507 insufficient storage"),
            anyhow::anyhow!("Unconfirmed WPS upload"),
            anyhow::anyhow!("reconciliation-required"),
            anyhow::Error::new(wps365_sdk::client::FolderResolutionError::ParentMissing),
            anyhow::anyhow!("scope-unavailable: selected folder deleted"),
            anyhow::anyhow!("NoSuchBucket: bucket does not exist (HTTP 404)"),
            anyhow::anyhow!("WEBDAV_MOVE_UNRESOLVED"),
            anyhow::anyhow!("S3_PUBLICATION_UNRESOLVED"),
            anyhow::Error::new(crate::storage_config::SftpHostIdentityError::Changed),
            anyhow::anyhow!("encryption key changed while encrypted files exist"),
        ];

        for err in non_offline {
            let kind = classify_error(&err);
            assert_ne!(
                kind,
                ErrorKind::TransientRemoteNotFound,
                "error {err:#} must never classify as TransientRemoteNotFound"
            );
            assert!(
                !is_offline_sync_error(&err),
                "error {err:#} must never classify as offline"
            );
        }
    }

    #[test]
    fn expands_cross_driver_config_repairs_and_preserves_secret_guards() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage.json");

        let mut wps = cfg(
            "wps",
            &[
                ("folders", " 1:2 , , 1:2 , 3:4 "),
                ("drive_base", "  https://drive.example  "),
                ("track_original_recovery", "YES"),
                ("transform_compress", "none"),
                ("delete_remote_mode", "   "),
            ],
        );
        let r = auto_repair_storage_config_inner(&storage, None, &mut wps, false).unwrap();
        assert!(r.len() >= 5);
        assert_eq!(wps.options["folders"], "1:2,3:4");
        assert_eq!(wps.options["drive_base"], "https://drive.example");
        assert_eq!(wps.options["track_original_recovery"], "true");
        assert!(!wps.options.contains_key("transform_compress"));
        assert!(!wps.options.contains_key("delete_remote_mode"));

        let mut od = cfg(
            "onedrive",
            &[
                ("root", " /docs/work/ "),
                ("cloud_files", "true"),
                ("access_token", "must-stay-for-guard"),
            ],
        );
        let _ = auto_repair_storage_config_inner(&storage, None, &mut od, false).unwrap();
        assert_eq!(od.options["root"], "docs/work");
        assert!(!od.options.contains_key("cloud_files"));
        assert_eq!(od.options.get("access_token").map(String::as_str), Some("must-stay-for-guard"));

        let mut gd = cfg(
            "google-drive",
            &[
                ("root_id", "  folder123  "),
                ("drive_id", "   "),
                ("scope", "drive"),
                ("access_token", "must-stay-for-guard"),
            ],
        );
        let _ = auto_repair_storage_config_inner(&storage, None, &mut gd, false).unwrap();
        assert_eq!(gd.options["root_id"], "folder123");
        assert!(!gd.options.contains_key("drive_id"));
        assert!(!gd.options.contains_key("scope"));
        assert_eq!(gd.options.get("access_token").map(String::as_str), Some("must-stay-for-guard"));

        let mut s3 = cfg(
            "s3",
            &[
                ("endpoint", " https://s3.example "),
                ("region", "   "),
                ("multipart_part_mib", "2"),
                ("multipart_concurrency", "99"),
            ],
        );
        let _ = auto_repair_storage_config_inner(&storage, None, &mut s3, false).unwrap();
        assert_eq!(s3.options["endpoint"], "https://s3.example");
        assert!(!s3.options.contains_key("region"));
        assert_eq!(s3.options["multipart_part_mib"], "5");
        assert_eq!(s3.options["multipart_concurrency"], "16");

        let mut dav = cfg(
            "webdav",
            &[
                ("http2", "ON"),
                ("http3", "invalid"),
                ("tls_ca_file", "  C:/ca.pem  "),
            ],
        );
        let _ = auto_repair_storage_config_inner(&storage, None, &mut dav, false).unwrap();
        assert_eq!(dav.options["http2"], "true");
        assert!(!dav.options.contains_key("http3"));
        assert_eq!(dav.options["tls_ca_file"], "C:/ca.pem");
    }

    #[test]
    fn open_with_repair_retry_recovers_transient_and_fails_closed() {
        let mut calls = 0u32;
        let mut repaired = 0u32;
        let ok = open_with_repair_retry(
            "wps",
            None,
            3,
            || false,
            |_| {
                calls += 1;
                if calls == 1 {
                    Err(anyhow::anyhow!("connection reset by peer"))
                } else {
                    Ok("connected")
                }
            },
            |kind, _, _| {
                assert_eq!(kind, ErrorKind::NetworkOrTransport);
                repaired += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(ok, "connected");
        assert_eq!(calls, 2);
        assert_eq!(repaired, 1);

        // HoldUserAction must fail closed on attempt 1 without invoking repair_fn.
        let mut calls = 0u32;
        let mut repaired = 0u32;
        let err = open_with_repair_retry::<(), _, _, _>(
            "wps",
            None,
            3,
            || false,
            |_| {
                calls += 1;
                Err(anyhow::anyhow!("encryption key changed"))
            },
            |_, _, _| {
                repaired += 1;
                true
            },
        );
        assert!(err.is_err());
        assert_eq!(calls, 1);
        assert_eq!(repaired, 0);

        // Declining repair must also fail closed on attempt 1.
        let mut calls = 0u32;
        let err = open_with_repair_retry::<(), _, _, _>(
            "onedrive",
            None,
            3,
            || false,
            |_| {
                calls += 1;
                Err(anyhow::anyhow!("HTTP 401 unauthorized"))
            },
            |_, _, _| false,
        );
        assert!(err.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn backup_is_unique_same_second_and_verified_before_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage.json");
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        let b1 = backup_storage_config(&storage, Some(&state), b"first").unwrap();
        let b2 = backup_storage_config(&storage, Some(&state), b"second").unwrap();
        assert_ne!(b1, b2, "same-second backups must use unique names");
        assert_eq!(fs::read(&b1).unwrap(), b"first");
        assert_eq!(fs::read(&b2).unwrap(), b"second");

        // backup_and_remove_stale_file writes a verified backup before deleting.
        let stale = dir.path().join("wps-session.json");
        fs::write(&stale, b"session-bytes").unwrap();
        assert!(backup_and_remove_stale_file(&stale, Some(&state), "wps-session"));
        assert!(!stale.exists());
        let saved = fs::read_dir(&state)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("wps-session.bak-"))
            .expect("verified backup must exist");
        assert_eq!(fs::read(saved.path()).unwrap(), b"session-bytes");

        // Candidate-first repair: persist + strict readback updates caller config.
        let mut cfg = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "s3".into(),
            options: BTreeMap::from([
                ("check_seconds".into(), "1".into()),
                ("bucket".into(), "my-bucket".into()),
            ]),
            credentials: BTreeMap::new(),
        };
        fs::write(&storage, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let before = cfg.clone();
        // Force unreadable original by removing permission/replacing path in a separate temp test:
        // verify dry-run does not touch disk, and real persist verifies readback.
        let dry = auto_repair_storage_config_inner(&storage, Some(&state), &mut cfg, false).unwrap();
        assert!(!dry.is_empty());
        assert_eq!(cfg.options["check_seconds"], "10");
        assert_ne!(before.options["check_seconds"], cfg.options["check_seconds"]);
        let on_disk_before = Config::read(&storage).unwrap();
        assert_eq!(on_disk_before.options["check_seconds"], "1");

        let mut cfg2 = on_disk_before;
        let persisted = auto_repair_storage_config(&storage, Some(&state), &mut cfg2).unwrap();
        assert!(!persisted.is_empty());
        assert_eq!(cfg2.options["check_seconds"], "10");
        assert_eq!(Config::read(&storage).unwrap().options["check_seconds"], "10");
    }

    #[test]
    fn repair_refuses_existing_config_from_another_family() -> Result<()> {
        let dir=tempfile::tempdir()?;let state=dir.path().join("state");fs::create_dir(&state)?;
        let path=dir.path().join("storage.json");
        let mut caller:Config=serde_json::from_str(r#"{"backend":"s3","processor_family":"cloudsync","options":{"check_seconds":"1"}}"#)?;
        let foreign=br#"{"backend":"s3","processor_family":"restic","options":{"check_seconds":"1"}}"#;
        fs::write(&path,foreign)?;
        assert!(auto_repair_storage_config(&path,Some(&state),&mut caller).is_err());
        assert_eq!(caller.options["check_seconds"],"1");
        assert_eq!(fs::read(&path)?,foreign);
        assert_eq!(fs::read_dir(&state)?.count(),0);
        Ok(())
    }

    fn wps_index(dir: &Path, meta: &[(&str, &str)], row: &str) -> PathBuf {
        let path = dir.join("wps-sync.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;",
        )
        .unwrap();
        db.execute("INSERT INTO wps_base VALUES('a.bin',?1)", [row]).unwrap();
        for (key, value) in meta {
            db.execute("INSERT INTO wps_meta VALUES(?1,?2)", [key, value]).unwrap();
        }
        path
    }

    const PLAIN_ROW: &str = r#"{"kind":"file","stored_codec":"plain"}"#;
    const CRYPT_ROW: &str = r#"{"kind":"file","stored_codec":"zstd+crypt"}"#;

    #[test]
    fn encryption_evidence_that_cannot_be_checked_counts_as_encrypted() {
        let mut wrong = Vec::new();
        for case in ["healthy", "garbage", "not a file", "broken table", "undecodable row", "unreadable last-known-good", "locked"] {
            let dir = tempfile::tempdir().unwrap();
            let index = wps_index(dir.path(), &[], if case == "undecodable row" { "{\"stored" } else { PLAIN_ROW });
            let lock = Connection::open(&index).unwrap();
            match case {
                "garbage" => fs::write(dir.path().join("google-drive.db"), vec![0xDE; 8192]).unwrap(),
                "not a file" => fs::create_dir(dir.path().join("direct.db")).unwrap(),
                "broken table" => crate::db_recovery::break_schema_entry(&index, "wps_base"),
                "unreadable last-known-good" => {
                    fs::write(dir.path().join(crate::db_recovery::LKG_META_FILE), b"{truncated").unwrap()
                }
                "locked" => lock.execute_batch("BEGIN EXCLUSIVE").unwrap(),
                _ => {}
            }
            if workspace_has_encrypted_files(Some(dir.path())) != (case != "healthy") {
                wrong.push(case);
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn encryption_probe_leaves_the_state_directory_as_it_was() {
        let parent = tempfile::tempdir().unwrap();
        // The path holds characters that SQLite would decode in a file URI.
        let state = parent.path().join("state %41#1 \u{6587}");
        fs::create_dir(&state).unwrap();
        let index = wps_index(&state, &[], PLAIN_ROW);
        let writer = Connection::open(&index).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; UPDATE wps_base SET path='b.bin';").unwrap();
        drop(writer);
        let inventory = || {
            let mut files: Vec<_> = fs::read_dir(&state)
                .unwrap()
                .map(|e| e.unwrap().path())
                .map(|p| (p.clone(), fs::read(p).unwrap()))
                .collect();
            files.sort();
            files
        };
        let before = inventory();
        assert_eq!(before.len(), 1, "the index was closed cleanly");
        assert!(!workspace_has_encrypted_files(Some(&state)));
        // An empty WAL makes the Direct preflight hold the workspace.
        assert!(inventory() == before, "the probe changed the state directory");

        // Rows that only a live WAL has still count.
        let writer = Connection::open(&index).unwrap();
        writer.execute("UPDATE wps_base SET data=?1", [CRYPT_ROW]).unwrap();
        assert!(state.join("wps-sync.db-wal").metadata().unwrap().len() > 0);
        assert!(workspace_has_encrypted_files(Some(&state)));
    }

    #[test]
    fn cached_plain_flag_is_trusted_only_while_no_key_was_recorded() {
        // The flag is written when the index opens. Files encrypted after that
        // leave it at 0 until the next open, which runs after config repair.
        let key = ("crypt_key_fingerprint_v1", "abc");
        let plain = ("has_encrypted_files_v1", "0");
        for (meta, row, encrypted) in [
            (vec![plain], PLAIN_ROW, false),
            (vec![plain, key], PLAIN_ROW, false),
            (vec![plain, key], CRYPT_ROW, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            wps_index(dir.path(), &meta, row);
            assert_eq!(workspace_has_encrypted_files(Some(dir.path())), encrypted, "{meta:?} {row}");
        }
    }

    #[test]
    fn backup_pruning_keeps_the_newest_of_one_second() {
        let dir = tempfile::tempdir().unwrap();
        let backups = [6, 7, 8, 9, 10].map(|n| dir.path().join(format!("repaired-config-backup-1700000000-42-{n}.json")));
        for b in &backups {
            fs::write(b, b"{}").unwrap();
        }
        prune_old_backups(dir.path(), &backups[4]);
        assert!(backups[4].exists(), "the backup just written was deleted");
    }

    #[test]
    fn corrupt_config_without_explicit_family_never_restores_from_backup() {
        let dir = tempfile::tempdir().unwrap();
        for n in [9, 10] {
            let name = format!("repaired-config-backup-1700000000-42-{n}.json");
            let config = cfg("s3", &[("bucket", &n.to_string())]);
            fs::write(dir.path().join(name), serde_json::to_vec(&config).unwrap()).unwrap();
        }
        let storage = dir.path().join("storage.json");
        fs::write(&storage, b"{").unwrap();
        assert!(Config::read_or_recover(&storage, Some(dir.path())).is_err());
        assert_eq!(fs::read(&storage).unwrap(),b"{");
        assert!(dir.path().join("repaired-config-backup-1700000000-42-10.json").exists());
    }

    fn unchanged_after_failed_repair(storage: &Path, state: &Path, mut config: Config) {
        config.options.insert("check_seconds".into(), "1".into());
        fs::write(storage, serde_json::to_vec(&config).unwrap()).unwrap();
        let original = fs::read(storage).unwrap();
        let before = config.clone();
        assert!(auto_repair_storage_config(storage, Some(state), &mut config).is_err());
        assert!(fs::read(storage).unwrap() == original, "config file changed");
        assert!(config.options == before.options, "in-memory config changed");
        let parent = storage.parent().unwrap();
        assert_eq!(fs::read_dir(parent).unwrap().count(), 1, "temporary file left behind");
    }

    #[test]
    fn failed_backup_leaves_config_file_and_memory_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        // The name is valid, but adding a backup suffix exceeds the 255-unit limit.
        let storage = dir.path().join(format!("{}.json", "s".repeat(240)));
        unchanged_after_failed_repair(&storage, &dir.path().join("no-state"), cfg("s3", &[("bucket", "b")]));
    }

    #[test]
    fn unreadable_replacement_leaves_config_file_and_memory_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        // Accepted as stored, but over the 1 MiB read limit once rewritten with indentation.
        let mut config = cfg("s3", &[("bucket", "b")]);
        config.options.extend((0..65_000).map(|n| (format!("k{n:05}"), "v".to_owned())));
        unchanged_after_failed_repair(&dir.path().join("storage.json"), state.path(), config);
    }

    #[test]
    fn blocked_replacement_reports_failure_and_leaves_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage.json");
        fs::create_dir(&storage).unwrap();
        fs::write(storage.join("kept"), b"x").unwrap();
        assert!(write_config_atomic(&storage, &cfg("s3", &[]),b"").is_err());
        assert!(storage.join("kept").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}


#[cfg(test)]
#[test]
fn onedrive_v2_encryption_evidence_protects_bad_or_unreadable_authority() -> Result<()> {
    let d=tempfile::tempdir()?;
    let path=d.path().join(crate::storage_config::ONEDRIVE_INDEX_NAME);
    let db=rusqlite::Connection::open(&path)?;
    db.execute_batch("PRAGMA application_id=1129533252; PRAGMA user_version=2;
       CREATE TABLE authority(singleton INTEGER,generation INTEGER);
       INSERT INTO authority VALUES(1,1);
       CREATE TABLE snapshot(singleton INTEGER);
       INSERT INTO snapshot VALUES(1);
       CREATE TABLE remote_item(id TEXT);
       CREATE TABLE baseline(entry TEXT);
       INSERT INTO baseline VALUES('{\"stored_codec\":\"plain\"}');")?;
    drop(db);
    assert!(!workspace_has_encrypted_files(Some(d.path())));
    let db=rusqlite::Connection::open(&path)?;
    db.execute("UPDATE baseline SET entry=?1",[r#"{"stored_codec":"zstd+crypt"}"#])?;
    assert!(workspace_has_encrypted_files(Some(d.path())));
    db.execute("UPDATE baseline SET entry='broken json'",[])?;
    assert!(workspace_has_encrypted_files(Some(d.path())));
    db.execute_batch("DROP TABLE authority;")?;drop(db);
    assert!(workspace_has_encrypted_files(Some(d.path())));Ok(())
}
