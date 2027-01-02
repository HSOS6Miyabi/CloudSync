//! Guarded WPS 365 recycle-bin listing, pre-flight original-object qualification,
//! active target-conflict refusal, durable single-shot restore journal, and
//! mandatory post-flight metadata + parent + content readback verification.
//!
//! Native WPS endpoints (`GET /api/v5/recycles` and `POST /api/v3/recycles/batch/recover`)
//! carry NO server-side conditional-restore (`fver`/`fsha`/`If-None-Match`) guard:
//! - Live `/api/v5/recycles` reports `"ftype": "delfile"` for deleted files and
//!   `"ftype": "delfolder"` for deleted folders.
//! - Live `/api/v3/recycles/batch/recover` silently auto-renames a recovered
//!   object (e.g. `name(1).txt`) on active target-name collision while still
//!   returning HTTP 200 `{"result":"ok"}`, and reports already-restored / missing
//!   items via HTTP 200 `"faillist": [{"result":"fileNotExists", ...}]`.
//!
//! Therefore, CloudSync enforces:
//! 1. Unfiltered read-only parent directory conflict & active-ID refusal BEFORE arming.
//! 2. Unique non-expired `/api/v5/recycles` exact-(ID, parent, name, kind, version, size, SHA-1) qualification.
//! 3. `create_new` file-backed single-use JSONL intent journal `sync_all()`ed BEFORE submission (never replayed).
//! 4. Independent post-flight `observe_directory_readonly` + `observe_commit_metadata_exact`
//!    (+ optional full byte download SHA-1/BLAKE3 verification for files, or child enumeration for folders),
//!    detecting any TOCTOU server auto-rename as an explicit `HOLD` error.

use anyhow::{bail, ensure, Context, Result};
use cloudsync_base::remote_recycle::{
    recycle_status_for_strategy, NativeRecyclePresence, RecycleAdvertisement, RecycleOpEvidence,
    RecycleOperations, RecycleStatus, RecycleStrategy, RecycleViewOrigin,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(test)]
use protocol_digest::Digest as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wps365_sdk::client::{WpsClient, WpsFile, WpsRecycleEntry, WpsRecycleTarget};

fn now_unix_secs() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before UNIX_EPOCH")?
        .as_secs() as i64)
}

#[cfg(test)]
fn sha1_hex(bytes: &[u8]) -> String {
    let mut h = protocol_digest::Sha1::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_canonical_file_kind(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("file") || kind.eq_ignore_ascii_case("delfile")
}

fn is_canonical_folder_kind(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("folder") || kind.eq_ignore_ascii_case("delfolder")
}

/// Redact user/principal display fields from raw WPS recycle JSON before archiving or printing.
pub fn redact_recycle_raw(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return raw.clone();
    };
    let mut out = serde_json::Map::with_capacity(obj.len());
    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "creator" | "modifier" | "operator" | "user_nickname" | "nickname" | "avatar"
        ) {
            out.insert(k.clone(), json!("<redacted-principal>"));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedRecycleEntryView {
    pub record_id: Option<String>,
    pub group_id: Option<i64>,
    pub file_id: Option<i64>,
    pub parent_id: Option<i64>,
    pub name: Option<String>,
    pub ftype: Option<String>,
    pub version: Option<i64>,
    pub size: Option<i64>,
    pub sha1: Option<String>,
    pub ctime: Option<i64>,
    pub mtime: Option<i64>,
    pub deleted_at: Option<i64>,
    pub remaining_days: Option<i64>,
    pub expire_time: Option<i64>,
    pub deleted: Option<bool>,
    pub expired: bool,
    pub duplicate: bool,
    pub raw: Value,
}

impl ScopedRecycleEntryView {
    pub fn from_entry(entry: &WpsRecycleEntry, redact_principals: bool) -> Self {
        Self {
            record_id: entry.record_id.clone(),
            group_id: entry.group_id,
            file_id: entry.file_id,
            parent_id: entry.parent_id,
            name: entry.name.clone(),
            ftype: entry.ftype.clone(),
            version: entry.version,
            size: entry.size,
            sha1: entry.sha1.clone(),
            ctime: entry.ctime,
            mtime: entry.mtime,
            deleted_at: entry.deleted_at,
            remaining_days: entry.remaining_days,
            expire_time: entry.expire_time,
            deleted: entry.deleted,
            expired: entry.expired,
            duplicate: entry.duplicate,
            raw: if redact_principals {
                redact_recycle_raw(&entry.raw)
            } else {
                entry.raw.clone()
            },
        }
    }
}

/// Static WPS 365 native recycle capability boundary.
///
/// Audit invariant:
/// - `GET /api/v5/recycles` is a corp-wide / account-wide listing filtered
///   client-side by `(group_id, parent_id)` — it is NOT a workspace-scoped
///   provider bin enumeration and NEVER authorizes workspace-scoped purge/empty.
/// - `POST /api/v3/recycles/batch/recover` carries no server-side `fver`/`fsha`
///   or `If-None-Match` guard and silently auto-renames on active name collision;
///   single-shot guarded restore requires `restore_original_once` preflight,
///   durable intent journal, and post-flight readback.
/// - Workspace-scoped native `permanent_delete` and `purge` lack protocol proof
///   and remain strictly `Unsupported` (HOLD).
pub fn wps_native_recycle_advertisement() -> RecycleAdvertisement {
    RecycleAdvertisement {
        native_presence: NativeRecyclePresence::Present,
        operations: RecycleOperations {
            send: RecycleOpEvidence::Advertised,
            list: RecycleOpEvidence::Advertised,
            preview: RecycleOpEvidence::Unknown,
            restore: RecycleOpEvidence::Advertised,
            permanent_delete: RecycleOpEvidence::Unsupported,
            purge: RecycleOpEvidence::Unsupported,
        },
    }
}

/// Evaluate WPS native recycle status without fabricating workspace qualification.
/// Unproven workspace-scoped native purge/permanent-delete always stays HOLD.
pub fn wps_workspace_recycle_status(
    scope: [u8; 32],
    strategy: RecycleStrategy,
    requested: Option<bool>,
) -> RecycleStatus {
    recycle_status_for_strategy(
        false,
        scope,
        wps_native_recycle_advertisement(),
        None,
        None,
        strategy,
        requested,
        RecycleViewOrigin::Unavailable,
    )
}

/// Explicitly reject any attempt to derive workspace-scoped purge/empty
/// authorization from a corp-wide `ScopedRecycleScanView`.
pub fn refuse_wps_corp_list_as_workspace_purge(view: &ScopedRecycleScanView) -> Result<()> {
    bail!(
        "WPS corp-wide recycle listing (corp_id={:?}, matched={}) is read-only observation only and cannot authorize workspace-scoped purge or unguarded restore",
        view.corp_id,
        view.matched_count
    );
}

/// Verify that a single-shot guarded restore target matches the expected
/// authenticated workspace `(group_id, parent_id)` before preflight.
pub fn verify_wps_restore_target_workspace_scope(
    target: &WpsRecycleTarget,
    expected_group_id: i64,
    expected_parent_id: i64,
) -> Result<()> {
    target.validate()?;
    ensure!(
        expected_group_id > 0
            && expected_parent_id >= 0
            && target.group_id == expected_group_id
            && target.parent_id == expected_parent_id,
        "WPS restore target escapes selected workspace group/parent scope"
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedRecycleScanView {
    pub corp_id: Option<i64>,
    pub group_filter: Option<i64>,
    pub parent_filter: Option<i64>,
    pub expire_window: Option<i64>,
    pub terminal: bool,
    pub total_scanned: usize,
    pub matched_count: usize,
    pub entries: Vec<ScopedRecycleEntryView>,
}

pub fn list_scoped_recycles(
    client: &WpsClient,
    corp_id: Option<i64>,
    group_filter: Option<i64>,
    parent_filter: Option<i64>,
    page_size: u32,
    max_pages: usize,
    redact_principals: bool,
) -> Result<ScopedRecycleScanView> {
    if let Some(g) = group_filter {
        ensure!(g > 0, "group filter must be positive");
    }
    if let Some(p) = parent_filter {
        ensure!(p >= 0, "parent filter must be >= 0");
    }
    let now = now_unix_secs()?;
    let scan = client.scan_recycles(corp_id, page_size, max_pages, Some(now))?;
    let total_scanned = scan.entries.len();
    let entries: Vec<ScopedRecycleEntryView> = scan
        .entries
        .iter()
        .filter(|e| group_filter.is_none_or(|g| e.group_id == Some(g)))
        .filter(|e| parent_filter.is_none_or(|p| e.parent_id == Some(p)))
        .map(|e| ScopedRecycleEntryView::from_entry(e, redact_principals))
        .collect();
    Ok(ScopedRecycleScanView {
        corp_id,
        group_filter,
        parent_filter,
        expire_window: scan.expire,
        terminal: scan.terminal,
        total_scanned,
        matched_count: entries.len(),
        entries,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OccupyingParentItem {
    pub file_id: i64,
    pub name: String,
    pub ftype: String,
    pub version: i64,
    pub size: i64,
    pub sha1: String,
}

impl OccupyingParentItem {
    fn from_wps_file(f: &WpsFile) -> Self {
        Self {
            file_id: f.id,
            name: f.fname.clone(),
            ftype: f.ftype.clone(),
            version: f.fver,
            size: f.fsize,
            sha1: f.fsha.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RestorePreflightDecision {
    Qualified {
        same_path_recycle_candidates: usize,
        recycle_ftype: Option<String>,
        recycle_version: Option<i64>,
        recycle_size: Option<i64>,
        recycle_sha1: Option<String>,
        deleted_at: Option<i64>,
    },
    RefusedAlreadyActive {
        occupying: OccupyingParentItem,
    },
    RefusedTargetConflict {
        occupying: OccupyingParentItem,
    },
    RefusedRecycleQualification {
        same_path_recycle_candidates: usize,
        reason: String,
    },
}

impl RestorePreflightDecision {
    pub fn is_qualified(&self) -> bool {
        matches!(self, Self::Qualified { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePreflightReport {
    pub target: WpsRecycleTarget,
    pub mutation_attempted: bool,
    pub result: RestorePreflightDecision,
}

struct QualifiedCandidate {
    report: RestorePreflightReport,
    entry: Option<WpsRecycleEntry>,
}

fn qualify_internal(
    client: &WpsClient,
    target: &WpsRecycleTarget,
    corp_id: Option<i64>,
    page_size: u32,
    max_pages: usize,
) -> Result<QualifiedCandidate> {
    target.validate()?;
    ensure!(
        is_canonical_file_kind(&target.ftype) || is_canonical_folder_kind(&target.ftype),
        "WPS guarded original-object restore supports only file or folder targets, got {:?}",
        target.ftype
    );

    // 1. Exact unfiltered read-only terminal parent directory check BEFORE arming or mutating.
    let parent_files = client.list_children(target.group_id, target.parent_id)?;
    if let Some(active_same_id) = parent_files.iter().find(|f| f.id == target.file_id && !f.deleted) {
        return Ok(QualifiedCandidate {
            report: RestorePreflightReport {
                target: target.clone(),
                mutation_attempted: false,
                result: RestorePreflightDecision::RefusedAlreadyActive {
                    occupying: OccupyingParentItem::from_wps_file(active_same_id),
                },
            },
            entry: None,
        });
    }
    if let Some(occupying) = parent_files
        .iter()
        .find(|f| !f.deleted && (f.fname == target.name || f.fname.eq_ignore_ascii_case(&target.name)))
    {
        return Ok(QualifiedCandidate {
            report: RestorePreflightReport {
                target: target.clone(),
                mutation_attempted: false,
                result: RestorePreflightDecision::RefusedTargetConflict {
                    occupying: OccupyingParentItem::from_wps_file(occupying),
                },
            },
            entry: None,
        });
    }

    // 2. Complete terminal `/api/v5/recycles` scan + unique non-expired candidate qualification.
    let now = now_unix_secs()?;
    let scan = client.scan_recycles(corp_id, page_size, max_pages, Some(now))?;
    let same_path_recycle_candidates =
        scan.same_path_candidate_count(target.group_id, target.parent_id, &target.name);
    match scan.find_unique_recoverable(target) {
        Ok(entry) => Ok(QualifiedCandidate {
            report: RestorePreflightReport {
                target: target.clone(),
                mutation_attempted: false,
                result: RestorePreflightDecision::Qualified {
                    same_path_recycle_candidates,
                    recycle_ftype: entry.ftype.clone(),
                    recycle_version: entry.version,
                    recycle_size: entry.size,
                    recycle_sha1: entry.sha1.clone(),
                    deleted_at: entry.deleted_at,
                },
            },
            entry: Some(entry.clone()),
        }),
        Err(err) => Ok(QualifiedCandidate {
            report: RestorePreflightReport {
                target: target.clone(),
                mutation_attempted: false,
                result: RestorePreflightDecision::RefusedRecycleQualification {
                    same_path_recycle_candidates,
                    reason: err.to_string(),
                },
            },
            entry: None,
        }),
    }
}

pub fn qualify_restore_target(
    client: &WpsClient,
    target: &WpsRecycleTarget,
    corp_id: Option<i64>,
    page_size: u32,
    max_pages: usize,
) -> Result<RestorePreflightReport> {
    Ok(qualify_internal(client, target, corp_id, page_size, max_pages)?.report)
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub corp_id: Option<i64>,
    pub page_size: u32,
    pub max_pages: usize,
    pub verify_bytes: bool,
    pub postflight_polls: usize,
    pub postflight_poll_delay: Duration,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            corp_id: None,
            page_size: 100,
            max_pages: 20,
            verify_bytes: true,
            postflight_polls: 15,
            postflight_poll_delay: Duration::from_millis(300),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoredChildSummary {
    pub file_id: i64,
    pub name: String,
    pub ftype: String,
    pub version: i64,
    pub size: i64,
    pub sha1: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedByteReadback {
    pub size: u64,
    pub sha1: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WpsRecycleRestoreReceipt {
    pub target: WpsRecycleTarget,
    pub same_path_recycle_candidates_before: usize,
    pub mutation_attempted: bool,
    pub intent_journal: String,
    pub recover_ack: Value,
    pub observed_file_id: i64,
    pub observed_group_id: i64,
    pub observed_parent_id: i64,
    pub observed_name: String,
    pub observed_ftype: String,
    pub observed_version: i64,
    pub observed_size: i64,
    pub observed_sha1: String,
    pub byte_readback: Option<VerifiedByteReadback>,
    pub folder_children: Option<Vec<RestoredChildSummary>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RestoreOutcome {
    Verified(WpsRecycleRestoreReceipt),
    RefusedPreflight(RestorePreflightReport),
}

fn append_journal_line(file: &mut fs::File, sequence: usize, phase: &str, payload: Value) -> Result<()> {
    let ts = now_unix_secs().unwrap_or(0);
    let record = json!({
        "schema": 1,
        "sequence": sequence,
        "timestamp": ts,
        "phase": phase,
        "payload": payload,
    });
    let mut line = serde_json::to_vec(&record)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_all()?;
    Ok(())
}

/// Execute at most one guarded original-object restore:
/// - Fails closed with 0 network mutations if `intent_journal` already exists.
/// - Returns `RestoreOutcome::RefusedPreflight` (without creating `intent_journal`
///   or sending any POST) if the target is already active, blocked by an active
///   same-name object, or absent/unqualified in `/api/v5/recycles`.
/// - Arms `intent_journal` on disk (`sync_all`) before the single-shot POST, and
///   independently verifies post-flight live parent listing, exact metadata,
///   exact original name (catching silent server `(1)` auto-renames as `HOLD`),
///   and optional byte readback digests.
pub fn restore_original_once(
    client: &WpsClient,
    target: &WpsRecycleTarget,
    intent_journal: &Path,
    options: &RestoreOptions,
) -> Result<RestoreOutcome> {
    match fs::symlink_metadata(intent_journal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
        Ok(_) => bail!(
            "WPS recycle restore intent journal already exists ({}); refusing automatic replay",
            intent_journal.display()
        ),
    }
    if let Some(parent) = intent_journal.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure!(
            parent.is_dir(),
            "WPS recycle restore intent journal parent directory does not exist: {}",
            parent.display()
        );
    }

    let qualified = qualify_internal(
        client,
        target,
        options.corp_id,
        options.page_size,
        options.max_pages,
    )?;
    let Some(entry) = qualified.entry else {
        return Ok(RestoreOutcome::RefusedPreflight(qualified.report));
    };
    let same_path_candidates = match &qualified.report.result {
        RestorePreflightDecision::Qualified {
            same_path_recycle_candidates,
            ..
        } => *same_path_recycle_candidates,
        _ => 1,
    };

    let mut journal_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(intent_journal)
        .with_context(|| {
            format!(
                "arm single-use WPS recycle restore intent journal {}",
                intent_journal.display()
            )
        })?;
    #[cfg(windows)]
    let _ = cloudsync_base::managed_local_security::private_file(intent_journal);

    append_journal_line(
        &mut journal_file,
        0,
        "armed",
        json!({
            "target": target,
            "same_path_recycle_candidates": same_path_candidates,
        }),
    )?;

    let recover_ack = match client.recover_recycle_entry_once(&entry) {
        Ok(ack) => {
            append_journal_line(&mut journal_file, 1, "ack-received", json!({ "ack": &ack }))?;
            ack
        }
        Err(err) => {
            let _ = append_journal_line(
                &mut journal_file,
                1,
                "submission-error-retained",
                json!({ "error": err.to_string() }),
            );
            return Err(err.context(
                "WPS recycle single-shot restore submission failed or was unverified; intent journal retained",
            ));
        }
    };

    // Mandatory post-flight read-only observation (zero POST replay).
    let polls = options.postflight_polls.max(1);
    let mut observed_in_parent: Option<WpsFile> = None;
    for attempt in 0..polls {
        let dir_files = client.list_children(target.group_id, target.parent_id)?;
        if let Some(found) = dir_files
            .into_iter()
            .find(|f| f.id == target.file_id && !f.deleted)
        {
            observed_in_parent = Some(found);
            break;
        }
        if attempt + 1 < polls && !options.postflight_poll_delay.is_zero() {
            cloudsync_transfer_io::sleep(options.postflight_poll_delay);
        }
    }

    let Some(parent_item) = observed_in_parent else {
        let _ = append_journal_line(
            &mut journal_file,
            2,
            "hold-postflight-absent",
            json!({ "group_id": target.group_id, "parent_id": target.parent_id, "file_id": target.file_id }),
        );
        bail!(
            "WPS restore post-flight HOLD: restored object ({}/{}) was not observed in parent {} after acknowledgement; intent journal retained",
            target.group_id,
            target.file_id,
            target.parent_id
        );
    };

    let is_file = is_canonical_file_kind(&target.ftype);
    let meta = if is_file && client.ordinary_commit_metadata_supported() {
        client.observe_commit_metadata_exact(target.group_id, target.file_id)?
    } else {
        let m = client.metadata(target.file_id)?;
        wps365_sdk::client::CommitMetadataObservation {
            file_id: m.id,
            version: m.fver,
            group_id: m.groupid,
            parent_id: Some(m.parentid),
            name: Some(m.fname),
            size: u64::try_from(m.fsize).ok(),
            sha1: (!m.fsha.is_empty()).then_some(m.fsha),
            mtime: Some(m.mtime),
            kind: Some(m.ftype),
            deleted: Some(m.deleted),
        }
    };
    let meta_name = meta.name.clone().unwrap_or_else(|| parent_item.fname.clone());
    if parent_item.fname != target.name || meta_name != target.name {
        let _ = append_journal_line(
            &mut journal_file,
            2,
            "hold-postflight-renamed",
            json!({
                "expected_name": target.name,
                "observed_parent_name": parent_item.fname,
                "observed_meta_name": meta_name,
                "file_id": target.file_id,
            }),
        );
        bail!(
            "WPS restore post-flight HOLD: provider silently renamed restored object ({}/{}) to {:?} (expected {:?}) due to concurrent target conflict; intent journal retained",
            target.group_id,
            target.file_id,
            parent_item.fname,
            target.name
        );
    }

    let kind_ok = if is_file {
        !parent_item.is_folder()
            && meta
                .kind
                .as_deref()
                .is_none_or(|k| k.eq_ignore_ascii_case("file"))
    } else {
        parent_item.is_folder()
            && meta.kind.as_deref().is_none_or(|k| {
                k.eq_ignore_ascii_case("folder") || k.eq_ignore_ascii_case("sharefolder")
            })
    };
    let version_ok = if is_file {
        meta.version == target.version && parent_item.fver == target.version
    } else {
        // Folder listings and metadata on WPS v5 may report fver 0 or 1; folder
        // object identity is pinned by exact 64-bit `file_id` + `parent_id` + `fname`.
        meta.version >= 0 && parent_item.fver >= 0
    };
    let size_ok = if is_file {
        parent_item.fsize == target.size && meta.size == Some(target.size as u64)
    } else {
        parent_item.fsize >= 0
    };
    let sha_ok = if let Some(expected_sha) = target.sha1.as_deref().filter(|s| !s.is_empty()) {
        parent_item.fsha.eq_ignore_ascii_case(expected_sha)
            && meta
                .sha1
                .as_deref()
                .is_none_or(|s| s.is_empty() || s.eq_ignore_ascii_case(expected_sha))
    } else {
        true
    };
    let live_ok = !parent_item.deleted
        && meta.deleted != Some(true)
        && meta.group_id == target.group_id
        && meta.file_id == target.file_id
        && meta.parent_id == Some(target.parent_id);

    if !(kind_ok && version_ok && size_ok && sha_ok && live_ok) {
        let _ = append_journal_line(
            &mut journal_file,
            2,
            "hold-postflight-mismatch",
            json!({
                "parent_item": {
                    "id": parent_item.id,
                    "fname": parent_item.fname,
                    "ftype": parent_item.ftype,
                    "fver": parent_item.fver,
                    "fsize": parent_item.fsize,
                    "fsha": parent_item.fsha,
                    "deleted": parent_item.deleted,
                },
                "meta_version": meta.version,
                "meta_parent": meta.parent_id,
                "meta_size": meta.size,
                "meta_sha1": meta.sha1,
                "meta_kind": meta.kind,
                "meta_deleted": meta.deleted,
            }),
        );
        bail!(
            "WPS restore post-flight HOLD: restored object ({}/{}) attributes differ from expected target; intent journal retained",
            target.group_id,
            target.file_id
        );
    }

    let (byte_readback, folder_children) = if is_file {
        if options.verify_bytes {
            // Recycle/listing size and SHA1 identify stored provider bytes,
            // not decrypted logical bytes. A known protocol SHA can use the
            // existing exact raw visitor without even invoking the codec.
            let expected=target.sha1.as_deref().filter(|v|!v.is_empty()).or_else(||
                meta.sha1.as_deref().filter(|v|v.len()==40&&v.bytes().all(|b|b.is_ascii_hexdigit())));
            let (got_size,got_sha1,got_b3)=if let Some(sha1)=expected{
                let size=u64::try_from(target.size).context("invalid recycle stored extent")?;
                let (_,stored)=client.visit_verified_stored_revision(target.group_id,target.file_id,meta.version,size,
                    sha1,None,|wire|Ok(std::io::copy(wire,&mut std::io::sink())?))?;
                (stored.size,stored.sha1,stored.blake3)
            }else{
                // Missing provider checksum still requires the SDK's strict
                // independent actual wire revision proof, not metadata only.
                let dl=client.observe_logical_b3(target.group_id,target.file_id)?;
                ensure!(dl.group_id==target.group_id&&dl.file_id==target.file_id&&dl.version==meta.version,
                    "WPS restore post-flight content revision changed; intent journal retained");
                (dl.stored_size,dl.stored_sha1,dl.stored_hash)
            };
            if i64::try_from(got_size).ok() != Some(target.size)
                || target
                    .sha1
                    .as_deref().filter(|v|!v.is_empty())
                    .is_some_and(|exp| !got_sha1.eq_ignore_ascii_case(exp))
            {
                let _ = append_journal_line(
                    &mut journal_file,
                    2,
                    "hold-postflight-content-mismatch",
                    json!({
                        "expected_size": target.size,
                        "got_size": got_size,
                        "expected_sha1": target.sha1,
                        "got_sha1": got_sha1,
                    }),
                );
                bail!(
                    "WPS restore post-flight HOLD: restored file ({}/{}) byte content differs from expected SHA-1/size",
                    target.group_id,
                    target.file_id
                );
            }
            (
                Some(VerifiedByteReadback {
                    size: got_size,
                    sha1: got_sha1,
                    blake3: got_b3,
                }),
                None,
            )
        } else {
            (None, None)
        }
    } else {
        let children = client
            .list_children(target.group_id, target.file_id)?
            .into_iter()
            .filter(|c| !c.deleted)
            .map(|c| RestoredChildSummary {
                file_id: c.id,
                name: c.fname,
                ftype: c.ftype,
                version: c.fver,
                size: c.fsize,
                sha1: c.fsha,
            })
            .collect();
        (None, Some(children))
    };

    let receipt = WpsRecycleRestoreReceipt {
        target: target.clone(),
        same_path_recycle_candidates_before: same_path_candidates,
        mutation_attempted: true,
        intent_journal: intent_journal.display().to_string(),
        recover_ack,
        observed_file_id: parent_item.id,
        observed_group_id: target.group_id,
        observed_parent_id: target.parent_id,
        observed_name: parent_item.fname,
        observed_ftype: parent_item.ftype,
        observed_version: meta.version,
        observed_size: parent_item.fsize,
        observed_sha1: parent_item.fsha,
        byte_readback,
        folder_children,
    };

    append_journal_line(
        &mut journal_file,
        2,
        "verified",
        json!({
            "observed_file_id": receipt.observed_file_id,
            "observed_name": receipt.observed_name,
            "observed_version": receipt.observed_version,
            "observed_size": receipt.observed_size,
            "observed_sha1": receipt.observed_sha1,
            "byte_readback": receipt.byte_readback,
            "folder_children_count": receipt.folder_children.as_ref().map(Vec::len),
        }),
    )?;

    Ok(RestoreOutcome::Verified(receipt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use wps365_sdk::Config as SdkConfig;

    fn http_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn http_json(body: &str) -> Vec<u8> {
        http_response("200 OK", "application/json", body.as_bytes())
    }

    struct LoopbackServer {
        base: String,
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl LoopbackServer {
        fn spawn(
            handler: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);
            let handler = Arc::new(handler);
            let join = std::thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let mut header_end = None;
                            let mut content_len = 0usize;
                            loop {
                                match stream.read(&mut chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&chunk[..n]);
                                        if header_end.is_none() {
                                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                                let end = pos + 4;
                                                header_end = Some(end);
                                                let head = String::from_utf8_lossy(&buf[..end]);
                                                for line in head.lines() {
                                                    if let Some((k, v)) = line.split_once(':') {
                                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                                            content_len = v.trim().parse().unwrap_or(0);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(end) = header_end {
                                            if buf.len() >= end + content_len {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            let end = header_end.unwrap_or(buf.len());
                            let head = String::from_utf8_lossy(&buf[..end]);
                            let req_line = head.lines().next().unwrap_or("");
                            let body = if end < buf.len() {
                                String::from_utf8_lossy(&buf[end..]).into_owned()
                            } else {
                                String::new()
                            };
                            let resp = handler(req_line, &body);
                            let _ = stream.write_all(&resp);
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                base,
                stop,
                join: Some(join),
            }
        }
    }

    impl Drop for LoopbackServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.base.trim_start_matches("http://"));
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    fn make_client(base: &str) -> WpsClient {
        let cfg = SdkConfig::wps()
            .with_option("cookie", "wps_sid=test-session")
            .with_option("drive_base", base)
            .with_option("account_base", base)
            .with_option("plus_base", base);
        WpsClient::from_config(&cfg, None).unwrap()
    }

    #[test]
    fn guarded_restore_qualifies_exact_generation_verifies_bytes_and_refuses_conflict_or_replay() {
        let payload_gen1 = b"exact original generation 1 v2 payload";
        let sha1_gen1 = sha1_hex(payload_gen1);
        let size_gen1 = payload_gen1.len() as i64;
        let payload_gen2 = b"younger generation 2 v1 payload!!";
        let sha1_gen2 = sha1_hex(payload_gen2);
        let size_gen2 = payload_gen2.len() as i64;

        let restored = Arc::new(AtomicBool::new(false));
        let conflict_occupant = Arc::new(AtomicBool::new(false));
        let recover_posts = Arc::new(AtomicUsize::new(0));

        let restored_srv = Arc::clone(&restored);
        let conflict_srv = Arc::clone(&conflict_occupant);
        let posts_srv = Arc::clone(&recover_posts);
        let sha1_g1_srv = sha1_gen1.clone();
        let sha1_g2_srv = sha1_gen2.clone();

        let srv_holder: Arc<std::sync::OnceLock<String>> = Arc::new(std::sync::OnceLock::new());
        let srv_holder_cb = Arc::clone(&srv_holder);

        // One clock for all answers: a new time would look like a new version.
        let started = now_unix_secs().unwrap();
        let srv = LoopbackServer::spawn(move |req_line, body| {
            let parts: Vec<&str> = req_line.split_whitespace().take(2).collect();
            match parts.as_slice() {
                ["GET", "/api/v3/islogin"] => http_json(r#"{"result":"ok","userid":1662033382}"#),
                ["POST", "/passport/secure/api/grant_token"] => http_json(r#"{"result":"ok","exp":3600}"#),
                ["GET", p] if p.starts_with("/api/v5/groups/100/files/601/download") => {
                    let base = srv_holder_cb.get().unwrap();
                    http_json(&format!(
                        r#"{{"result":"ok","url":"{base}/blob/601","sha1":"{sha1_g1_srv}","fsize":{size_gen1}}}"#
                    ))
                }
                ["GET", p] if p.starts_with("/api/v5/groups/100/files?") => {
                    if conflict_srv.load(Ordering::SeqCst) {
                        let m_conflict = now_unix_secs().unwrap_or(1700000100) - 100;
                        http_json(&format!(
                            r#"{{"result":"ok","files":[{{"id":999,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"file","fver":1,"fsize":12,"fsha":"0123456789abcdef0123456789abcdef01234567","mtime":{m_conflict},"deleted":false}}],"next_offset":-1}}"#,
                        ))
                    } else if restored_srv.load(Ordering::SeqCst) {
                        let m_restored = started - 50;
                        http_json(&format!(
                            r#"{{"result":"ok","files":[{{"id":601,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"file","fver":2,"fsize":{size_gen1},"fsha":"{sha1_g1_srv}","mtime":{m_restored},"deleted":false}}],"next_offset":-1}}"#
                        ))
                    } else {
                        http_json(r#"{"result":"ok","files":[],"next_offset":-1}"#)
                    }
                }
                ["GET", p] if p.starts_with("/api/v5/recycles?") => {
                    let now = now_unix_secs().unwrap_or(1700000600);
                    let m1 = now - 600;
                    let m2 = now - 590;
                    if restored_srv.load(Ordering::SeqCst) {
                        http_json(&format!(
                            r#"{{"result":"ok","expire":7776000,"recycles":[
                                {{"fileid":602,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"delfile","fver":1,"fsize":{size_gen2},"fsha":"{sha1_g2_srv}","mtime":{m2},"deleted":true}}
                            ]}}"#
                        ))
                    } else {
                        http_json(&format!(
                            r#"{{"result":"ok","expire":7776000,"recycles":[
                                {{"fileid":601,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"delfile","fver":2,"fsize":{size_gen1},"fsha":"{sha1_g1_srv}","mtime":{m1},"deleted":true}},
                                {{"fileid":602,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"delfile","fver":1,"fsize":{size_gen2},"fsha":"{sha1_g2_srv}","mtime":{m2},"deleted":true}}
                            ]}}"#
                        ))
                    }
                }
                ["POST", "/api/v3/recycles/batch/recover"] => {
                    posts_srv.fetch_add(1, Ordering::SeqCst);
                    let parsed: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(parsed, json!({"fileids": [601], "groupids": []}));
                    restored_srv.store(true, Ordering::SeqCst);
                    http_json(r#"{"result":"ok","groupid":100,"parentid":300,"dest":"probe"}"#)
                }
                ["GET", p] if p.starts_with("/api/v5/files/601/metadata") => {
                    let m_restored = started - 50;
                    http_json(&format!(
                        r#"{{"result":"ok","fileinfo":{{"id":601,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"file","fver":2,"fsize":{size_gen1},"fsha":"{sha1_g1_srv}","mtime":{m_restored},"deleted":false}}}}"#
                    ))
                }
                ["GET", "/blob/601"] => http_response("200 OK", "application/octet-stream", payload_gen1),
                _ => http_json(r#"{"result":"unexpected"}"#),
            }
        });
        srv_holder.set(srv.base.clone()).unwrap();

        let client = make_client(&srv.base);
        let temp = tempfile::tempdir().unwrap();
        let target_g1 = WpsRecycleTarget::new(
            100,
            601,
            300,
            "doc.txt",
            "file",
            2,
            size_gen1,
            Some(sha1_gen1.clone()),
        )
        .unwrap();

        // 1. Pre-flight target-conflict refusal when another active item occupies "doc.txt".
        conflict_occupant.store(true, Ordering::SeqCst);
        let journal_conflict = temp.path().join("conflict-intent.jsonl");
        let conflict_out = restore_original_once(
            &client,
            &target_g1,
            &journal_conflict,
            &RestoreOptions::default(),
        )
        .unwrap();
        assert!(matches!(
            conflict_out,
            RestoreOutcome::RefusedPreflight(RestorePreflightReport {
                mutation_attempted: false,
                result: RestorePreflightDecision::RefusedTargetConflict { occupying },
                ..
            }) if occupying.file_id == 999
        ));
        assert!(!journal_conflict.exists());
        assert_eq!(recover_posts.load(Ordering::SeqCst), 0);

        // 2. Clear conflict -> exact Gen 1 (id=601, fver=2) restore + byte readback verification.
        conflict_occupant.store(false, Ordering::SeqCst);
        let journal_ok = temp.path().join("restore-601.jsonl");
        let ok_out = restore_original_once(
            &client,
            &target_g1,
            &journal_ok,
            &RestoreOptions::default(),
        )
        .unwrap();
        match ok_out {
            RestoreOutcome::Verified(receipt) => {
                assert_eq!(receipt.same_path_recycle_candidates_before, 2);
                assert_eq!(receipt.observed_file_id, 601);
                assert_eq!(receipt.observed_version, 2);
                assert_eq!(receipt.observed_name, "doc.txt");
                let rb = receipt.byte_readback.unwrap();
                assert_eq!(rb.sha1, sha1_gen1);
            }
            other => panic!("expected Verified receipt, got {other:?}"),
        }
        assert_eq!(recover_posts.load(Ordering::SeqCst), 1);

        // 3. Reusing the existing intent journal fails closed with 0 additional POSTs.
        assert!(restore_original_once(
            &client,
            &target_g1,
            &journal_ok,
            &RestoreOptions::default(),
        )
        .is_err());
        assert_eq!(recover_posts.load(Ordering::SeqCst), 1);

        // 4. Repeat restore with a fresh intent journal refuses at pre-flight (`RefusedAlreadyActive`) with 0 POSTs.
        let journal_repeat = temp.path().join("restore-601-repeat.jsonl");
        let repeat_out = restore_original_once(
            &client,
            &target_g1,
            &journal_repeat,
            &RestoreOptions::default(),
        )
        .unwrap();
        assert!(matches!(
            repeat_out,
            RestoreOutcome::RefusedPreflight(RestorePreflightReport {
                mutation_attempted: false,
                result: RestorePreflightDecision::RefusedAlreadyActive { occupying },
                ..
            }) if occupying.file_id == 601
        ));
        assert!(!journal_repeat.exists());
        assert_eq!(recover_posts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn postflight_detects_toctou_server_auto_rename_and_holds_journal() {
        let payload = b"toctou payload";
        let sha1 = sha1_hex(payload);
        let size = payload.len() as i64;
        let restored = Arc::new(AtomicBool::new(false));
        let restored_srv = Arc::clone(&restored);
        let sha1_srv = sha1.clone();

        let srv = LoopbackServer::spawn(move |req_line, _| {
            let parts: Vec<&str> = req_line.split_whitespace().take(2).collect();
            match parts.as_slice() {
                ["GET", "/api/v3/islogin"] => http_json(r#"{"result":"ok","userid":1662033382}"#),
                ["POST", "/passport/secure/api/grant_token"] => http_json(r#"{"result":"ok","exp":3600}"#),
                ["GET", p] if p.starts_with("/api/v5/groups/100/files?") => {
                    if restored_srv.load(Ordering::SeqCst) {
                        let now = now_unix_secs().unwrap_or(1700000600);
                        let m_occ = now - 50;
                        let m_ren = now - 49;
                        // Simulate concurrent writer taking "doc.txt" right before recover so WPS renamed 601 -> "doc(1).txt"
                        http_json(&format!(
                            r#"{{"result":"ok","files":[
                                {{"id":888,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"file","fver":1,"fsize":4,"fsha":"0000000000000000000000000000000000000000","mtime":{m_occ},"deleted":false}},
                                {{"id":601,"groupid":100,"parentid":300,"fname":"doc(1).txt","ftype":"file","fver":1,"fsize":{size},"fsha":"{sha1_srv}","mtime":{m_ren},"deleted":false}}
                            ],"next_offset":-1}}"#
                        ))
                    } else {
                        http_json(r#"{"result":"ok","files":[],"next_offset":-1}"#)
                    }
                }
                ["GET", p] if p.starts_with("/api/v5/recycles?") => {
                    let m_del = now_unix_secs().unwrap_or(1700000600) - 600;
                    http_json(&format!(
                        r#"{{"result":"ok","expire":7776000,"recycles":[
                            {{"fileid":601,"groupid":100,"parentid":300,"fname":"doc.txt","ftype":"delfile","fver":1,"fsize":{size},"fsha":"{sha1_srv}","mtime":{m_del},"deleted":true}}
                        ]}}"#
                    ))
                }
                ["POST", "/api/v3/recycles/batch/recover"] => {
                    restored_srv.store(true, Ordering::SeqCst);
                    http_json(r#"{"result":"ok","groupid":100,"parentid":300,"dest":"probe"}"#)
                }
                ["GET", p] if p.starts_with("/api/v5/files/601/metadata") => {
                    let m_ren = now_unix_secs().unwrap_or(1700000600) - 49;
                    http_json(&format!(
                        r#"{{"result":"ok","fileinfo":{{"id":601,"groupid":100,"parentid":300,"fname":"doc(1).txt","ftype":"file","fver":1,"fsize":{size},"fsha":"{sha1_srv}","mtime":{m_ren},"deleted":false}}}}"#
                    ))
                }
                _ => http_json(r#"{"result":"unexpected"}"#),
            }
        });

        let client = make_client(&srv.base);
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("toctou-hold.jsonl");
        let target =
            WpsRecycleTarget::new(100, 601, 300, "doc.txt", "file", 1, size, Some(sha1)).unwrap();
        let err = restore_original_once(&client, &target, &journal, &RestoreOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains("HOLD"), "unexpected error: {err}");
        let journal_text = fs::read_to_string(&journal).unwrap();
        assert!(journal_text.contains("\"hold-postflight-renamed\""));
        assert!(journal_text.contains("\"doc(1).txt\""));
    }

    #[test]
    fn wps_corp_wide_list_cannot_authorize_workspace_purge_or_foreign_scope_restore() {
        let ad = wps_native_recycle_advertisement();
        assert_eq!(ad.native_presence, NativeRecyclePresence::Present);
        assert_eq!(ad.operations.permanent_delete, RecycleOpEvidence::Unsupported);
        assert_eq!(ad.operations.purge, RecycleOpEvidence::Unsupported);
        assert_ne!(ad.operations.restore, RecycleOpEvidence::Qualified);
        assert_ne!(ad.operations.list, RecycleOpEvidence::Qualified);

        let scope = *blake3::hash(b"wps-workspace-a").as_bytes();
        for strategy in [
            RecycleStrategy::ProviderDefault,
            RecycleStrategy::NativeProvider,
            RecycleStrategy::MoveToOwnedTrash,
        ] {
            let status = wps_workspace_recycle_status(scope, strategy, Some(true));
            assert_eq!(status.view, RecycleViewOrigin::Unavailable);
            assert!(!status.native_operations.can_purge_scope(true, status.view));
            assert_eq!(
                status.native_operations.permanent_delete,
                RecycleOpEvidence::Unsupported
            );
            assert_eq!(status.native_operations.purge, RecycleOpEvidence::Unsupported);
            assert_ne!(status.effective_enabled, Some(true));
        }

        let scan = ScopedRecycleScanView {
            corp_id: Some(77),
            group_filter: Some(100),
            parent_filter: Some(300),
            expire_window: Some(7_776_000),
            terminal: true,
            total_scanned: 5,
            matched_count: 1,
            entries: vec![],
        };
        assert!(refuse_wps_corp_list_as_workspace_purge(&scan).is_err());

        let target = WpsRecycleTarget::new(
            100,
            601,
            300,
            "doc.txt",
            "file",
            1,
            10,
            Some("0".repeat(40)),
        )
        .unwrap();
        verify_wps_restore_target_workspace_scope(&target, 100, 300).unwrap();
        assert!(verify_wps_restore_target_workspace_scope(&target, 101, 300).is_err());
        assert!(verify_wps_restore_target_workspace_scope(&target, 100, 301).is_err());
    }
}
