//! Shared metadata-only multipart upload (MPU) authority and crash-recovery
//! journal in `state.db`.
//!
//! Invariants:
//! - Additive module (`multipart_authority` v1) in shared `state.db`; never
//!   stores payload bytes, credentials, or presigned URLs.
//! - `Reserve` is persisted BEFORE `CreateMultipartUpload` is dispatched.
//!   A lost `upload_id` transitions to `Unknown` (`HOLD`) and holds the target.
//! - Every part records `(part_number, wire_len, strong_etag)` with genuine
//!   RFC 9110 strong quoted validator ETag (no unquoted/weak fabrication).
//! - `Seal` enforces ordered parts (`1..=10000`), non-final part `>= 5 MiB`,
//!   exact total wire byte extent, and single-pass wire BLAKE3 digest.
//! - Durable CAS `Arm` precedes the single conditional `CompleteMultipartUpload`.
//! - Strict separation between exact qualified HTTP `412 PreconditionFailed`
//!   (`TerminalConflict412`, proving no publication side effect and authorizing
//!   precise `AbortMultipartUpload` for THAT `upload_id` only) vs network /
//!   timeout / 5xx / invalid-XML / S3-Error-in-200 (`Unknown`, NEVER blind
//!   abort, retry, or delete).
//! - Positive completion requires independent strong-ETag bounded readback
//!   matching exact `wire_len` and `wire_b3` before `Verified`.
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MODULE_NAME: &str = "multipart_authority";
pub const MODULE_VERSION: i64 = 1;
pub const S3_MAX_PARTS: i32 = 10_000;
pub const S3_MIN_NON_FINAL_PART_BYTES: u64 = 5 * 1024 * 1024;
pub const S3_MAX_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MAX_EVIDENCE_BYTES: usize = 64 * 1024;
const MAX_UPLOAD_ID_BYTES: usize = 4096;

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_op(op: &str) -> bool {
    is_lower_hex(op, 32) || is_lower_hex(op, 64)
}

fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 8192
        && !target.contains(['\0', '\\'])
        && target.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}

fn valid_owner(owner: &str) -> bool {
    !owner.is_empty() && owner.len() <= 256 && !owner.chars().any(char::is_control)
}

fn valid_upload_id(upload_id: &str) -> bool {
    !upload_id.is_empty()
        && upload_id.len() <= MAX_UPLOAD_ID_BYTES
        && !upload_id.chars().any(char::is_control)
}

/// Genuine RFC 9110 strong validator ETag (quoted, non-weak, printable ASCII
/// without embedded quotes, commas, or wildcards). Never silently quotes an
/// unquoted string or strips `W/` to fake a strong validator.
pub fn is_strong_etag(value: &str) -> bool {
    value.len() > 2
        && value.len() <= 256
        && value.starts_with('"')
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|b| (0x21..=0x7e).contains(b) && !matches!(*b, b'"' | b',' | b'*'))
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn native_overlap(a: &str, b: &str) -> Result<bool> {
    ensure!(valid_target(a) && valid_target(b), "invalid MPU target path");
    for (ca, cb) in a.split('/').zip(b.split('/')) {
        if !crate::transfer_intent::native_component_equal(ca, cb)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn native_active_overlap(conn: &Connection, scope: &str, target: &str) -> Result<bool> {
    let mut q = conn.prepare(
        "SELECT target FROM mpu_authority_intent WHERE scope=?1 AND phase NOT IN (6, 8)",
    )?;
    let mut rows = q.query([scope])?;
    while let Some(row) = rows.next()? {
        let existing: String = row.get(0)?;
        if native_overlap(&existing, target)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum MpuPhase {
    /// Reserved before `CreateMultipartUpload`. Crash here = lost `upload_id` -> `Unknown`/`HOLD`.
    Reserved = 0,
    /// Exact provider `upload_id` bound; parts are being uploaded.
    Bound = 1,
    /// All parts uploaded; wire BLAKE3 + total wire extent sealed.
    Sealed = 2,
    /// Durable CAS before sending single conditional `CompleteMultipartUpload`.
    Armed = 3,
    /// `CompleteMultipartUpload` returned positive HTTP 2xx + strong ETag; awaiting readback.
    CompletePositive = 4,
    /// Ambiguous outcome (lost `upload_id`, network/5xx/invalid XML on complete).
    /// NEVER blind abort, retry, or delete.
    Unknown = 5,
    /// Independent strong-ETag bounded readback verified exact wire extent & BLAKE3.
    Verified = 6,
    /// Exact qualified HTTP `412 PreconditionFailed` on `CompleteMultipartUpload`.
    /// Proves no publication side effect; authorizes precise abort of THIS `upload_id`.
    TerminalConflict412 = 7,
    /// Precisely aborted after proven no-side-effect (`Bound`/`Sealed`/`TerminalConflict412`)
    /// or pre-dispatch abandonment of `Reserved`.
    TerminalAborted = 8,
}

impl MpuPhase {
    pub fn decode(v: i64) -> Result<Self> {
        match v {
            0 => Ok(Self::Reserved),
            1 => Ok(Self::Bound),
            2 => Ok(Self::Sealed),
            3 => Ok(Self::Armed),
            4 => Ok(Self::CompletePositive),
            5 => Ok(Self::Unknown),
            6 => Ok(Self::Verified),
            7 => Ok(Self::TerminalConflict412),
            8 => Ok(Self::TerminalAborted),
            _ => bail!("unknown MPU authority phase {v}; preserve record"),
        }
    }

    /// Whether this phase still holds the target namespace against concurrent mutations.
    pub fn holds_target(self) -> bool {
        !matches!(self, Self::Verified | Self::TerminalAborted)
    }

    /// Whether precise `AbortMultipartUpload` is permitted for this phase.
    /// Explicitly forbids `Reserved`, `Armed`, `CompletePositive`, `Unknown`,
    /// `Verified`, and `TerminalAborted`.
    pub fn allows_precise_abort(self) -> bool {
        matches!(self, Self::Bound | Self::Sealed | Self::TerminalConflict412)
    }

    /// Whether startup sweep / orphan cleaners MUST NOT abort this `upload_id`.
    pub fn is_protected_from_blanket_abort(self) -> bool {
        matches!(
            self,
            Self::Reserved
                | Self::Armed
                | Self::CompletePositive
                | Self::Unknown
                | Self::Verified
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MpuReservation {
    pub op: String,
    pub owner_id: String,
    pub recipe_digest: String,
    pub target: String,
    pub create_only: bool,
    pub prior_etag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MpuPartRecord {
    pub part_number: i32,
    pub wire_len: u64,
    pub strong_etag: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MpuIntentRecord {
    pub op: String,
    pub owner_id: String,
    pub recipe_digest: String,
    pub target: String,
    pub create_only: bool,
    pub prior_etag: Option<String>,
    pub upload_id: Option<String>,
    pub phase: MpuPhase,
    pub wire_len: Option<u64>,
    pub wire_b3: Option<String>,
    pub logical_len: Option<u64>,
    pub complete_etag: Option<String>,
    pub verified_etag: Option<String>,
    pub verified_b3: Option<String>,
    pub evidence: Option<String>,
}

#[derive(Debug)]
pub struct MpuTargetHeld;
impl std::fmt::Display for MpuTargetHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unresolved MPU authority intent holds target namespace")
    }
}
impl std::error::Error for MpuTargetHeld {}

/// Check whether a shared `state.db` connection has any unresolved MPU
/// authority evidence. Safe to call on a read-only connection even if the
/// `multipart_authority` module has not yet been initialized.
pub fn has_pending_mpu_evidence(conn: &Connection) -> Result<bool> {
    let version: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module=?1",
            [MODULE_NAME],
            |r| r.get(0),
        )
        .optional()?;
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('mpu_authority_intent','mpu_authority_parts')",
        [],
        |r| r.get(0),
    )?;
    match version {
        None => {
            ensure!(count == 0, "orphaned multipart_authority tables without schema version");
            Ok(false)
        }
        Some(v) if v == MODULE_VERSION => {
            ensure!(count == 2, "multipart_authority schema incomplete");
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM mpu_authority_intent WHERE phase NOT IN (6, 8) OR phase NOT BETWEEN 0 AND 8)",
                [],
                |r| r.get(0),
            )?)
        }
        Some(other) => bail!("unknown multipart_authority module schema version {other}; preserve"),
    }
}

/// Check whether a specific provider `upload_id` is protected by an `Armed`,
/// `Unknown`, `CompletePositive`, `Reserved`, or `Verified` record in `state.db`.
/// Startup cleaners (`parts.unfinished()`) MUST check this before aborting any
/// remote upload ID.
pub fn is_upload_id_protected_in_conn(conn: &Connection, upload_id: &str) -> Result<bool> {
    if upload_id.is_empty() {
        return Ok(false);
    }
    let version: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module=?1",
            [MODULE_NAME],
            |r| r.get(0),
        )
        .optional()?;
    match version {
        None => Ok(false),
        Some(v) if v == MODULE_VERSION => {
            let protected: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM mpu_authority_intent WHERE upload_id=?1 AND phase IN (0, 3, 4, 5, 6))",
                [upload_id],
                |r| r.get(0),
            )?;
            Ok(protected)
        }
        // Fail closed on unknown future schema version: protect every upload_id!
        Some(_) => Ok(true),
    }
}

pub struct MpuAuthorityJournal {
    conn: Connection,
    scope: String,
}

impl MpuAuthorityJournal {
    pub fn open(mut conn: Connection, scope: &str) -> Result<Self> {
        ensure!(is_lower_hex(scope, 64), "invalid MPU authority scope digest");
        crate::ensure_schema(&mut conn, MODULE_NAME, MODULE_VERSION, |tx| {
            tx.execute_batch(
                "PRAGMA foreign_keys=ON;
                 CREATE TABLE mpu_authority_intent(
                     scope TEXT NOT NULL,
                     op TEXT NOT NULL,
                     owner_id TEXT NOT NULL,
                     recipe_digest TEXT NOT NULL CHECK(length(recipe_digest)=64),
                     target TEXT NOT NULL,
                     target_guard TEXT NOT NULL,
                     create_only INTEGER NOT NULL CHECK(create_only IN (0,1)),
                     prior_etag TEXT,
                     upload_id TEXT,
                     phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 8),
                     wire_len INTEGER,
                     wire_b3 TEXT,
                     logical_len INTEGER,
                     complete_etag TEXT,
                     verified_etag TEXT,
                     verified_b3 TEXT,
                     evidence TEXT,
                     created_epoch INTEGER NOT NULL,
                     updated_epoch INTEGER NOT NULL,
                     PRIMARY KEY(scope, op),
                     CHECK(phase=0 OR phase=5 OR phase=8 OR upload_id IS NOT NULL),
                     CHECK(phase NOT IN (2,3,4,6) OR (wire_len IS NOT NULL AND wire_b3 IS NOT NULL AND logical_len IS NOT NULL)),
                     CHECK(phase<>4 OR complete_etag IS NOT NULL),
                     CHECK(phase<>6 OR (verified_etag IS NOT NULL AND verified_b3 IS NOT NULL))
                 ) WITHOUT ROWID;
                 CREATE UNIQUE INDEX mpu_authority_active_target
                     ON mpu_authority_intent(scope, target_guard)
                     WHERE phase NOT IN (6, 8);
                 CREATE UNIQUE INDEX mpu_authority_active_upload
                     ON mpu_authority_intent(scope, upload_id)
                     WHERE upload_id IS NOT NULL AND phase NOT IN (6, 8);
                 CREATE TABLE mpu_authority_parts(
                     scope TEXT NOT NULL,
                     op TEXT NOT NULL,
                     part_number INTEGER NOT NULL CHECK(part_number BETWEEN 1 AND 10000),
                     wire_len INTEGER NOT NULL CHECK(wire_len >= 0 AND wire_len <= 5368709120),
                     strong_etag TEXT NOT NULL,
                     PRIMARY KEY(scope, op, part_number),
                     FOREIGN KEY(scope, op) REFERENCES mpu_authority_intent(scope, op) ON DELETE CASCADE
                 ) WITHOUT ROWID;",
            )?;
            Ok(())
        })?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        Ok(Self {
            conn,
            scope: scope.to_owned(),
        })
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Persist `Reserved` BEFORE calling `CreateMultipartUpload`.
    /// Holds the target namespace against concurrent uploads or ancestor/descendant overlap.
    pub fn reserve(&mut self, req: &MpuReservation) -> Result<()> {
        ensure!(valid_op(&req.op), "invalid MPU operation ID");
        ensure!(valid_owner(&req.owner_id), "invalid MPU owner ID");
        ensure!(is_lower_hex(&req.recipe_digest, 64), "invalid MPU recipe digest");
        ensure!(valid_target(&req.target), "invalid MPU target path");
        if let Some(ref etag) = req.prior_etag {
            ensure!(!req.create_only, "prior_etag cannot be combined with create_only");
            ensure!(is_strong_etag(etag), "prior_etag must be a valid strong validator");
        }
        let guard = req.target.to_lowercase();
        let now = now_epoch();
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let overlap: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM mpu_authority_intent
             WHERE scope=?1 AND phase NOT IN (6, 8) AND (
                 target_guard=?2
                 OR substr(target_guard, 1, length(?2)+1) = ?2||'/'
                 OR substr(?2, 1, length(target_guard)+1) = target_guard||'/'
             ))",
            params![self.scope, guard],
            |r| r.get(0),
        )?;
        if overlap || native_active_overlap(&tx, &self.scope, &req.target)? {
            return Err(MpuTargetHeld.into());
        }
        tx.execute(
            "INSERT INTO mpu_authority_intent(
                 scope, op, owner_id, recipe_digest, target, target_guard,
                 create_only, prior_etag, upload_id, phase,
                 created_epoch, updated_epoch
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 0, ?9, ?9)",
            params![
                self.scope,
                req.op,
                req.owner_id,
                req.recipe_digest,
                req.target,
                guard,
                i64::from(req.create_only),
                req.prior_etag,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Bind the exact provider `upload_id` returned by `CreateMultipartUpload`.
    /// CAS `Reserved (0) -> Bound (1)`.
    pub fn bind_upload_id(&mut self, op: &str, upload_id: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(valid_upload_id(upload_id), "invalid provider upload_id");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET upload_id=?3, phase=1, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase=0 AND upload_id IS NULL",
            params![self.scope, op, upload_id, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU bind_upload_id CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Abandon a `Reserved` record ONLY when the caller proves `CreateMultipartUpload`
    /// was never sent to the network. If `CreateMultipartUpload` was sent and the
    /// response was lost, the caller MUST call `record_unknown` instead.
    pub fn abandon_before_begin(&mut self, op: &str, reason: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(reason.len() <= MAX_EVIDENCE_BYTES, "evidence exceeds bound");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=8, evidence=?3, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase=0 AND upload_id IS NULL",
            params![self.scope, op, reason, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU abandon_before_begin CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Record a completed part with exact wire length and strong validator ETag.
    /// Requires `phase == Bound (1)`.
    pub fn record_part(
        &mut self,
        op: &str,
        part_number: i32,
        wire_len: u64,
        strong_etag: &str,
    ) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(
            (1..=S3_MAX_PARTS).contains(&part_number),
            "MPU part_number {part_number} out of S3 range 1..={S3_MAX_PARTS}"
        );
        ensure!(
            wire_len <= S3_MAX_PART_BYTES,
            "MPU part length {wire_len} out of S3 range"
        );
        ensure!(
            is_strong_etag(strong_etag),
            "MPU part ETag must be a genuine quoted strong validator"
        );
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bound: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM mpu_authority_intent WHERE scope=?1 AND op=?2 AND phase=1 AND upload_id IS NOT NULL)",
            params![self.scope, op],
            |r| r.get(0),
        )?;
        ensure!(bound, "MPU record_part requires Bound phase");
        tx.execute(
            "INSERT OR REPLACE INTO mpu_authority_parts(scope, op, part_number, wire_len, strong_etag)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![self.scope, op, part_number, wire_len as i64, strong_etag],
        )?;
        tx.execute(
            "UPDATE mpu_authority_intent SET updated_epoch=?3 WHERE scope=?1 AND op=?2 AND phase=1",
            params![self.scope, op, now_epoch()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Seal all uploaded parts with the single-pass wire BLAKE3 digest and exact
    /// wire/logical extents. Enforces S3 ordering (`1..=10000`), non-final part
    /// `>= 5 MiB`, and exact sum of part lengths == `wire_len`.
    /// CAS `Bound (1) -> Sealed (2)`.
    pub fn seal(
        &mut self,
        op: &str,
        wire_len: u64,
        wire_b3: &str,
        logical_len: u64,
    ) -> Result<Vec<MpuPartRecord>> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(is_lower_hex(wire_b3, 64), "invalid wire BLAKE3 digest");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parts = load_parts_tx(&tx, &self.scope, op)?;
        ensure!(
            !parts.is_empty() && parts.len() <= S3_MAX_PARTS as usize,
            "MPU seal requires 1..={S3_MAX_PARTS} parts"
        );
        let mut prev_n = 0i32;
        let mut sum = 0u64;
        for (idx, part) in parts.iter().enumerate() {
            ensure!(part.part_number > prev_n, "MPU parts must be strictly ordered");
            ensure!(is_strong_etag(&part.strong_etag), "MPU part has non-strong ETag");
            let is_final = idx + 1 == parts.len();
            if !is_final {
                ensure!(
                    part.wire_len >= S3_MIN_NON_FINAL_PART_BYTES,
                    "MPU non-final part {} length {} < 5 MiB minimum",
                    part.part_number,
                    part.wire_len
                );
            }
            sum = sum.checked_add(part.wire_len).context("MPU wire length overflow")?;
            prev_n = part.part_number;
        }
        ensure!(
            sum == wire_len,
            "MPU sealed wire_len ({wire_len}) differs from sum of parts ({sum})"
        );
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=2, wire_len=?3, wire_b3=?4, logical_len=?5, updated_epoch=?6
             WHERE scope=?1 AND op=?2 AND phase=1 AND upload_id IS NOT NULL",
            params![
                self.scope,
                op,
                wire_len as i64,
                wire_b3,
                logical_len as i64,
                now_epoch(),
            ],
        )?;
        ensure!(updated == 1, "MPU seal CAS refused");
        tx.commit()?;
        Ok(parts)
    }

    /// Durable CAS `Sealed (2) -> Armed (3)` BEFORE dispatching the single
    /// conditional `CompleteMultipartUpload`. Calling again after crash/restart
    /// fails because phase is already `Armed` (or later).
    pub fn arm_complete(&mut self, op: &str) -> Result<MpuIntentRecord> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=3, updated_epoch=?3
             WHERE scope=?1 AND op=?2 AND phase=2 AND upload_id IS NOT NULL
               AND wire_len IS NOT NULL AND wire_b3 IS NOT NULL",
            params![self.scope, op, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU arm_complete CAS refused (must be Sealed)");
        let rec = load_intent_tx(&tx, &self.scope, op)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Record positive HTTP 2xx `CompleteMultipartUpload` with genuine strong ETag.
    /// CAS `Armed (3) -> CompletePositive (4)`.
    pub fn record_complete_positive(&mut self, op: &str, complete_etag: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(
            is_strong_etag(complete_etag),
            "MPU complete_etag must be a genuine quoted strong validator"
        );
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=4, complete_etag=?3, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase=3",
            params![self.scope, op, complete_etag, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU record_complete_positive CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Record exact qualified HTTP `412 PreconditionFailed` on `CompleteMultipartUpload`.
    /// Proves no publication side effect; enables `authorize_precise_abort`.
    /// CAS `Armed (3) -> TerminalConflict412 (7)`.
    pub fn record_complete_conflict_412(&mut self, op: &str, evidence: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(evidence.len() <= MAX_EVIDENCE_BYTES, "evidence exceeds bound");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=7, evidence=?3, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase=3",
            params![self.scope, op, evidence, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU record_complete_conflict_412 CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Record ambiguous outcome (`Reserved` lost `upload_id`, `Armed` lost
    /// response/5xx/invalid XML, or `CompletePositive` inconclusive readback).
    /// Preserves all metadata and holds target; NEVER authorizes blind abort/retry/delete.
    pub fn record_unknown(&mut self, op: &str, evidence: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(evidence.len() <= MAX_EVIDENCE_BYTES, "evidence exceeds bound");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=5, evidence=?3, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase IN (0, 3, 4)",
            params![self.scope, op, evidence, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU record_unknown CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Record positive independent bounded readback verification matching exact
    /// strong ETag and sealed wire BLAKE3.
    /// CAS `CompletePositive (4) | Unknown (5) -> Verified (6)`.
    pub fn record_verified(
        &mut self,
        op: &str,
        verified_etag: &str,
        verified_b3: &str,
    ) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(
            is_strong_etag(verified_etag),
            "verified_etag must be a genuine quoted strong validator"
        );
        ensure!(is_lower_hex(verified_b3, 64), "invalid verified BLAKE3 digest");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rec = load_intent_tx(&tx, &self.scope, op)?;
        ensure!(
            matches!(rec.phase, MpuPhase::CompletePositive | MpuPhase::Unknown),
            "MPU record_verified requires CompletePositive or Unknown phase"
        );
        ensure!(
            rec.wire_b3.as_deref() == Some(verified_b3),
            "MPU readback BLAKE3 does not match sealed wire BLAKE3"
        );
        if rec.phase == MpuPhase::CompletePositive {
            ensure!(
                rec.complete_etag.as_deref() == Some(verified_etag),
                "MPU readback ETag does not match CompleteMultipartUpload strong ETag"
            );
        }
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=6, verified_etag=?3, verified_b3=?4, updated_epoch=?5
             WHERE scope=?1 AND op=?2 AND phase IN (4, 5)",
            params![self.scope, op, verified_etag, verified_b3, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU record_verified CAS refused");
        tx.commit()?;
        Ok(())
    }

    /// Authorize precise `AbortMultipartUpload` ONLY when proven no-side-effect
    /// (`Bound`, `Sealed`, or `TerminalConflict412`). Explicitly refuses
    /// `Reserved`, `Armed`, `CompletePositive`, `Unknown`, `Verified`, `TerminalAborted`.
    pub fn authorize_precise_abort(&self, op: &str) -> Result<(String, String)> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        let rec = self.load(op)?;
        ensure!(
            rec.phase.allows_precise_abort(),
            "refusing AbortMultipartUpload in phase {:?}; preserve evidence",
            rec.phase
        );
        let upload_id = rec
            .upload_id
            .context("MPU precise abort requires bound upload_id")?;
        Ok((rec.target, upload_id))
    }

    /// Mark a precisely aborted upload terminal after `AbortMultipartUpload` succeeds.
    /// CAS `Bound (1) | Sealed (2) | TerminalConflict412 (7) -> TerminalAborted (8)`.
    pub fn record_aborted(&mut self, op: &str, evidence: &str) -> Result<()> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        ensure!(evidence.len() <= MAX_EVIDENCE_BYTES, "evidence exceeds bound");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mpu_authority_intent
             SET phase=8, evidence=?3, updated_epoch=?4
             WHERE scope=?1 AND op=?2 AND phase IN (1, 2, 7)",
            params![self.scope, op, evidence, now_epoch()],
        )?;
        ensure!(updated == 1, "MPU record_aborted CAS refused (phase not abortable)");
        tx.commit()?;
        Ok(())
    }

    pub fn load(&self, op: &str) -> Result<MpuIntentRecord> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        load_intent_tx(&self.conn, &self.scope, op)
    }

    pub fn parts(&self, op: &str) -> Result<Vec<MpuPartRecord>> {
        ensure!(valid_op(op), "invalid MPU operation ID");
        load_parts_tx(&self.conn, &self.scope, op)
    }

    pub fn active_operations(&self) -> Result<Vec<MpuIntentRecord>> {
        let mut q = self.conn.prepare(
            "SELECT op FROM mpu_authority_intent WHERE scope=?1 AND phase NOT IN (6, 8) ORDER BY op",
        )?;
        let ops: Vec<String> = q
            .query_map([&self.scope], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        ops.into_iter().map(|op| self.load(&op)).collect()
    }

    pub fn is_upload_id_protected(&self, upload_id: &str) -> Result<bool> {
        is_upload_id_protected_in_conn(&self.conn, upload_id)
    }
}

fn load_parts_tx(conn: &Connection, scope: &str, op: &str) -> Result<Vec<MpuPartRecord>> {
    let mut q = conn.prepare(
        "SELECT part_number, wire_len, strong_etag
         FROM mpu_authority_parts
         WHERE scope=?1 AND op=?2
         ORDER BY part_number ASC",
    )?;
    let rows = q.query_map(params![scope, op], |r| {
        Ok(MpuPartRecord {
            part_number: r.get(0)?,
            wire_len: r.get::<_, i64>(1)? as u64,
            strong_etag: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn load_intent_tx(conn: &Connection, scope: &str, op: &str) -> Result<MpuIntentRecord> {
    let row = conn.query_row(
        "SELECT owner_id, recipe_digest, target, create_only, prior_etag, upload_id,
                phase, wire_len, wire_b3, logical_len, complete_etag,
                verified_etag, verified_b3, evidence
         FROM mpu_authority_intent
         WHERE scope=?1 AND op=?2",
        params![scope, op],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<i64>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
                r.get::<_, Option<String>>(13)?,
            ))
        },
    )?;
    let phase = MpuPhase::decode(row.6)?;
    Ok(MpuIntentRecord {
        op: op.to_owned(),
        owner_id: row.0,
        recipe_digest: row.1,
        target: row.2,
        create_only: row.3 != 0,
        prior_etag: row.4,
        upload_id: row.5,
        phase,
        wire_len: row.7.map(|v| v as u64),
        wire_b3: row.8,
        logical_len: row.9.map(|v| v as u64),
        complete_etag: row.10,
        verified_etag: row.11,
        verified_b3: row.12,
        evidence: row.13,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> String {
        "a".repeat(64)
    }
    fn recipe() -> String {
        "b".repeat(64)
    }
    fn digest(byte: u8) -> String {
        blake3::hash(&[byte]).to_hex().to_string()
    }
    fn reservation(op: &str, target: &str) -> MpuReservation {
        MpuReservation {
            op: op.to_owned(),
            owner_id: "serve-s3-owner".to_owned(),
            recipe_digest: recipe(),
            target: target.to_owned(),
            create_only: true,
            prior_etag: None,
        }
    }

    #[test]
    fn strong_etag_rejects_weak_and_unquoted() {
        assert!(is_strong_etag("\"abc123-2\""));
        assert!(!is_strong_etag("abc123-2"));
        assert!(!is_strong_etag("W/\"abc123-2\""));
        assert!(!is_strong_etag("\"\""));
        assert!(!is_strong_etag("\"*\""));
        assert!(!is_strong_etag("\"a,b\""));
    }

    #[test]
    fn happy_path_reserve_bind_seal_arm_complete_verify_releases_target() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let op1 = "1".repeat(32);
        let op2 = "2".repeat(32);
        let wire_b3 = digest(7);
        let mut j = MpuAuthorityJournal::open(crate::open(dir.path())?, &scope())?;
        j.reserve(&reservation(&op1, "dir/file.bin"))?;
        // Concurrent reservation on same target or ancestor/descendant must be held.
        assert!(j.reserve(&reservation(&op2, "dir/file.bin")).is_err());
        assert!(j.reserve(&reservation(&op2, "DIR/FILE.BIN")).is_err());
        assert!(j.reserve(&reservation(&op2, "dir")).is_err());
        assert!(j.reserve(&reservation(&op2, "dir/file.bin/sub")).is_err());

        j.bind_upload_id(&op1, "up-001")?;
        j.record_part(&op1, 1, 5 * 1024 * 1024, "\"etag-p1\"")?;
        j.record_part(&op1, 2, 1024, "\"etag-p2\"")?;
        let sealed_parts = j.seal(&op1, 5 * 1024 * 1024 + 1024, &wire_b3, 5 * 1024 * 1024)?;
        assert_eq!(sealed_parts.len(), 2);

        let armed = j.arm_complete(&op1)?;
        assert_eq!(armed.phase, MpuPhase::Armed);
        // Double arm MUST fail.
        assert!(j.arm_complete(&op1).is_err());
        // Armed upload MUST NOT be aborted.
        assert!(j.authorize_precise_abort(&op1).is_err());
        assert!(j.is_upload_id_protected("up-001")?);

        j.record_complete_positive(&op1, "\"final-etag-2\"")?;
        assert!(j.is_upload_id_protected("up-001")?);
        // Mismatched ETag or BLAKE3 must fail verification.
        assert!(j.record_verified(&op1, "\"other-etag-2\"", &wire_b3).is_err());
        assert!(j.record_verified(&op1, "\"final-etag-2\"", &digest(8)).is_err());
        j.record_verified(&op1, "\"final-etag-2\"", &wire_b3)?;

        assert!(!has_pending_mpu_evidence(&crate::open_existing(dir.path())?)?);
        // Target is now released for a new operation.
        j.reserve(&reservation(&op2, "dir/file.bin"))?;
        Ok(())
    }

    #[test]
    fn lost_upload_id_and_unknown_complete_hold_target_across_restart_and_refuse_abort() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let op1 = "a".repeat(32);
        let op2 = "b".repeat(32);
        let wire_b3 = digest(9);

        // Case 1: Lost upload_id after Reserve -> Unknown -> HOLD across restart.
        {
            let mut j = MpuAuthorityJournal::open(crate::open(dir.path())?, &scope())?;
            j.reserve(&reservation(&op1, "lost-begin.bin"))?;
            j.record_unknown(&op1, "network drop during CreateMultipartUpload")?;
        }
        {
            let mut j = MpuAuthorityJournal::open(crate::open_existing(dir.path())?, &scope())?;
            let rec = j.load(&op1)?;
            assert_eq!(rec.phase, MpuPhase::Unknown);
            assert!(j.authorize_precise_abort(&op1).is_err());
            assert!(j.record_aborted(&op1, "must fail").is_err());
            assert!(j.reserve(&reservation(&op2, "lost-begin.bin")).is_err());
        }

        // Case 2: Lost response after Armed -> Unknown -> protected from blanket abort -> later verified.
        let op3 = "c".repeat(32);
        {
            let mut j = MpuAuthorityJournal::open(crate::open_existing(dir.path())?, &scope())?;
            j.reserve(&reservation(&op3, "lost-complete.bin"))?;
            j.bind_upload_id(&op3, "up-lost-resp")?;
            j.record_part(&op3, 1, 1024, "\"p1\"")?;
            j.seal(&op3, 1024, &wire_b3, 1024)?;
            j.arm_complete(&op3)?;
            j.record_unknown(&op3, "503 Service Unavailable on CompleteMultipartUpload")?;
        }
        {
            let conn = crate::open_existing(dir.path())?;
            assert!(is_upload_id_protected_in_conn(&conn, "up-lost-resp")?);
            assert!(has_pending_mpu_evidence(&conn)?);
            let mut j = MpuAuthorityJournal::open(conn, &scope())?;
            assert!(j.authorize_precise_abort(&op3).is_err());
            assert!(j.record_complete_conflict_412(&op3, "late 412").is_err());
            // Independent readback discovers exact wire object -> transitions Unknown -> Verified.
            j.record_verified(&op3, "\"recovered-etag-1\"", &wire_b3)?;
            assert_eq!(j.load(&op3)?.phase, MpuPhase::Verified);
        }
        Ok(())
    }

    #[test]
    fn exact_412_conflict_authorizes_precise_abort_and_releases_target() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let op1 = "d".repeat(32);
        let op2 = "e".repeat(32);
        let wire_b3 = digest(42);
        let mut j = MpuAuthorityJournal::open(crate::open(dir.path())?, &scope())?;
        j.reserve(&reservation(&op1, "race.bin"))?;
        j.bind_upload_id(&op1, "up-412")?;
        j.record_part(&op1, 1, 4096, "\"p1\"")?;
        j.seal(&op1, 4096, &wire_b3, 4096)?;
        j.arm_complete(&op1)?;
        j.record_complete_conflict_412(&op1, "HTTP 412 PreconditionFailed")?;

        let (target, upload_id) = j.authorize_precise_abort(&op1)?;
        assert_eq!(target, "race.bin");
        assert_eq!(upload_id, "up-412");
        assert!(!j.is_upload_id_protected("up-412")?);
        j.record_aborted(&op1, "AbortMultipartUpload 204 after 412")?;
        assert_eq!(j.load(&op1)?.phase, MpuPhase::TerminalAborted);

        // Target is now clear for a subsequent attempt.
        j.reserve(&reservation(&op2, "race.bin"))?;
        Ok(())
    }

    #[test]
    fn seal_enforces_non_final_5mib_minimum_and_exact_extent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let op = "f".repeat(32);
        let wire_b3 = digest(11);
        let mut j = MpuAuthorityJournal::open(crate::open(dir.path())?, &scope())?;
        j.reserve(&reservation(&op, "small-part.bin"))?;
        j.bind_upload_id(&op, "up-small")?;
        j.record_part(&op, 1, 1024 * 1024, "\"p1\"")?;
        j.record_part(&op, 2, 1024, "\"p2\"")?;
        // Non-final part 1 is < 5 MiB -> seal MUST refuse.
        assert!(j.seal(&op, 1024 * 1024 + 1024, &wire_b3, 1024 * 1024).is_err());
        // Bound upload IS abortable since CompleteMultipartUpload was never armed.
        let (_, uid) = j.authorize_precise_abort(&op)?;
        assert_eq!(uid, "up-small");
        j.record_aborted(&op, "aborted after invalid part size")?;
        Ok(())
    }
}
