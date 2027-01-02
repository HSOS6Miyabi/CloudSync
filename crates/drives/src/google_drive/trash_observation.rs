//! Exact selected native-trash member observation and workspace-scoped native
//! recycle primitives. Never enumerate account-wide trash, never call
//! account-wide `emptyTrash`, and never infer logical membership from a name.
//!
//! ## Strict Leaf ETag vs. Ancestor/Subtree Scope Invariant
//! A Google Drive HTTP `If-Match: "<strong-etag>"` header on `PATCH` or `DELETE`
//! is **strictly a per-leaf conditional guard** on the target object's own
//! server entity-tag. It is **NOT** a whole-ancestor or whole-subtree
//! Compare-And-Swap (CAS) in Google Drive API v3:
//! - Unconditional writes (missing, empty, duplicate, weak, wildcard, or
//!   unknown ETag) are strictly forbidden before dispatch.
//! - Ancestors can still move or be trashed and descendants can still appear
//!   outside the leaf ETag; therefore every mutation MUST re-verify the full
//!   ancestor chain (with reverse readback) and subtree completeness both
//!   **before** and **after** provider dispatch, and MUST arm a durable
//!   unknown-commit record before dispatch so any ambiguous outcome holds
//!   across restarts without blind replay.
use super::{
    http::{json, Client, RetryPolicy},
    listing::{escape_query_literal, validate_metadata, FIELDS},
    valid_id, Item, Scope,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cloudsync_base::remote_recycle::{
    NativeDeletionObservation, NativeTrashPathSegment, RecycledGroupOrigin,
    UnqualifiedNativeTrashMember,
};
#[cfg(test)]
use cloudsync_base::remote_recycle::RecycleStrategy;
use reqwest::{header::ETAG, Method};
#[cfg(test)]
use reqwest::{header::IF_MATCH, StatusCode};
use rusqlite::{params, Connection, OptionalExtension};
#[cfg(test)]
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use std::{
    collections::{HashSet, VecDeque},
    fs, io,
    path::Path,
};

const MAX_ANCESTORS: usize = 128;
const MAX_LIST_PAGES: usize = 1024;
const MAX_SCOPED_TRASH_ITEMS: usize = 4096;
const MAX_SCOPED_VISITED_FOLDERS: usize = 16_384;

#[derive(Clone, Debug, Deserialize)]
struct NativeTrashItem {
    #[serde(flatten)]
    item: Item,
    #[serde(rename = "explicitlyTrashed")]
    explicitly_trashed: bool,
}

impl NativeTrashItem {
    fn same(&self, other: &Self) -> bool {
        self.explicitly_trashed == other.explicitly_trashed && self.item.same(&other.item)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeTrashPage {
    files: Vec<NativeTrashItem>,
    next_page_token: Option<String>,
    incomplete_search: bool,
}

/// Explicitly supported workspace-scoped native trash operations.
/// Account-wide `emptyTrash` is intentionally absent and strictly forbidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedNativeTrashOp {
    ObserveSelectedScope,
    Restore,
    PermanentDelete,
}

impl ScopedNativeTrashOp {
    #[cfg(test)]
    fn as_str(self) -> &'static str {
        match self {
            Self::ObserveSelectedScope => "observe_selected_scope",
            Self::Restore => "restore",
            Self::PermanentDelete => "permanent_delete",
        }
    }
}

/// Reject any account-wide `emptyTrash` operation name or Drive API route.
pub fn forbid_account_wide_empty_trash(route_or_op: &str) -> Result<()> {
    let lower = route_or_op.to_ascii_lowercase();
    ensure!(
        !lower.contains("emptytrash")
            && !lower.contains("empty_trash")
            && !lower.contains("empty-trash")
            && !lower.contains("/files/trash")
            && !lower.ends_with("/trash"),
        "account-wide Google Drive emptyTrash is strictly forbidden"
    );
    Ok(())
}

/// Parse only exact workspace-scoped native trash operations. Rejects unknown
/// operations and any spelling of account-wide `emptyTrash`.
pub fn parse_scoped_native_trash_op(raw: &str) -> Result<ScopedNativeTrashOp> {
    forbid_account_wide_empty_trash(raw)?;
    match raw {
        "observe_selected_scope" => Ok(ScopedNativeTrashOp::ObserveSelectedScope),
        "restore" => Ok(ScopedNativeTrashOp::Restore),
        "permanent_delete" => Ok(ScopedNativeTrashOp::PermanentDelete),
        _ => bail!("unknown or forbidden Google Drive native trash operation"),
    }
}

fn valid_op_id(op_id: &str) -> bool {
    op_id.len() == 32
        && op_id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn parse_origin(raw: &str) -> Result<RecycledGroupOrigin> {
    match raw {
        "native" => Ok(RecycledGroupOrigin::Native),
        "managed" => Ok(RecycledGroupOrigin::Managed),
        _ => bail!("invalid persisted native trash recycle origin"),
    }
}

#[cfg(test)]
fn origin_str(origin: RecycledGroupOrigin) -> &'static str {
    match origin {
        RecycledGroupOrigin::Native => "native",
        RecycledGroupOrigin::Managed => "managed",
    }
}

/// Strictly validate a strong HTTP leaf ETag (`"<opaque-tag>"`).
/// Rejects missing, empty (`""`), weak (`W/...`/`w/...`), wildcard (`*`/`"*"`),
/// unknown sentinel (`"unknown"`/`"null"`/`"none"`), or malformed entity-tags.
///
/// NOTE: Even a strict strong leaf ETag ONLY guards the leaf object under
/// `If-Match`. It is NOT whole-ancestor or whole-subtree CAS.
pub(super) fn validate_strict_strong_etag(tag: &str) -> Result<()> {
    ensure!(
        tag.len() >= 3
            && tag.len() <= 512
            && tag.starts_with('"')
            && tag.ends_with('"')
            && tag.bytes().all(|b| b.is_ascii_graphic()),
        "leaf ETag must be a non-empty strong quoted entity-tag; unconditional write forbidden"
    );
    let inner = &tag[1..tag.len() - 1];
    ensure!(
        !inner.is_empty()
            && !inner.contains('"')
            && inner != "*"
            && !inner.eq_ignore_ascii_case("unknown")
            && !inner.eq_ignore_ascii_case("null")
            && !inner.eq_ignore_ascii_case("none"),
        "leaf ETag cannot be empty, wildcard, or unknown; unconditional write forbidden"
    );
    Ok(())
}

fn parse_strict_strong_etag(headers: &reqwest::header::HeaderMap) -> Result<String> {
    let mut values = headers.get_all(ETAG).iter();
    let first = values
        .next()
        .context("missing leaf ETag header; unconditional Google Drive native trash write forbidden")?;
    ensure!(
        values.next().is_none(),
        "duplicate leaf ETag headers; refusing ambiguous Google Drive native trash write"
    );
    let raw = first
        .to_str()
        .context("invalid non-ASCII leaf ETag header; unconditional write forbidden")?;
    validate_strict_strong_etag(raw)?;
    Ok(raw.to_owned())
}

/// Opaque, non-cloneable, single-use authority token required for any
/// workspace-scoped Google Drive native trash restore or permanent deletion.
///
/// Invariants:
/// - No `Clone`, no `Copy`, no `Default`, no `Serialize`/`Deserialize`, and no
///   `pub` raw struct fields: callers cannot fabricate, mutate, or replay a
///   permit.
/// - Consumed by value on dispatch.
/// - Issued strictly from a verified authenticated account + exact `drive_id`
///   + `root_id` + prior group/origin + exact `object_id`/`object_version` +
///   verified ancestor chain + exact strong leaf `etag`.
/// - Leaf `etag` is strictly a per-leaf `If-Match` guard and is NOT
///   whole-ancestor/subtree CAS; mutation dispatch re-verifies ancestor chain
///   and subtree completeness both before and after provider mutation.
#[derive(Debug)]
pub struct NativeTrashAuthorityPermit {
    op_id: String,
    op: ScopedNativeTrashOp,
    account: String,
    drive_id: Option<String>,
    root_id: String,
    group_id: String,
    origin: RecycledGroupOrigin,
    object_id: String,
    object_version: String,
    parent_id: String,
    leaf_etag: String,
    confirm_irreversible: bool,
    issued_digest: [u8; 32],
    #[cfg_attr(not(test), allow(dead_code))]
    ancestor_chain: Vec<NativeTrashItem>,
}

impl NativeTrashAuthorityPermit {
    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    pub fn op(&self) -> ScopedNativeTrashOp {
        self.op
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn drive_id(&self) -> Option<&str> {
        self.drive_id.as_deref()
    }

    pub fn root_id(&self) -> &str {
        &self.root_id
    }

    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    pub fn origin(&self) -> RecycledGroupOrigin {
        self.origin
    }

    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    pub fn object_version(&self) -> &str {
        &self.object_version
    }

    pub fn parent_id(&self) -> &str {
        &self.parent_id
    }

    pub fn leaf_etag(&self) -> &str {
        &self.leaf_etag
    }

    pub fn confirm_irreversible(&self) -> bool {
        self.confirm_irreversible
    }

    pub fn issued_digest(&self) -> [u8; 32] {
        self.issued_digest
    }
}

/// Durable lifecycle state of a workspace-scoped native trash mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeTrashCommitState {
    /// Persisted with `synchronous=FULL` BEFORE provider dispatch. Surviving
    /// process crash in `Armed` is treated identically to `UnknownCommitHold`.
    Armed,
    /// Ambiguous provider outcome (HTTP timeout/transport error, 5xx, lost or
    /// malformed receipt, ambiguous 404, or post-mutation ancestor/subtree
    /// drift). Strictly HELD across restarts — no blind replay allowed.
    UnknownCommitHold,
    /// Clean pre-commit rejection (HTTP 412 Precondition Failed on strict leaf
    /// `If-Match`). `op_id` remains permanently burned against replay.
    RejectedPrecondition,
    /// Verified complete commit with post-mutation ancestor/subtree or exact
    /// before/after scope & absence proof.
    Committed,
}

impl NativeTrashCommitState {
    #[cfg(test)]
    fn as_str(self) -> &'static str {
        match self {
            Self::Armed => "armed",
            Self::UnknownCommitHold => "unknown_commit_hold",
            Self::RejectedPrecondition => "rejected_precondition",
            Self::Committed => "committed",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "armed" => Ok(Self::Armed),
            "unknown_commit_hold" => Ok(Self::UnknownCommitHold),
            "rejected_precondition" => Ok(Self::RejectedPrecondition),
            "committed" => Ok(Self::Committed),
            _ => bail!("invalid persisted native trash commit state"),
        }
    }

    pub fn is_unresolved_hold(self) -> bool {
        matches!(self, Self::Armed | Self::UnknownCommitHold)
    }
}

/// Inspectable durable record for a workspace-scoped native trash mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTrashUnknownCommitRecord {
    pub op_id: String,
    pub op: ScopedNativeTrashOp,
    pub account: String,
    pub drive_id: Option<String>,
    pub root_id: String,
    pub group_id: String,
    pub origin: RecycledGroupOrigin,
    pub object_id: String,
    pub object_version: String,
    pub parent_id: String,
    pub leaf_etag: String,
    pub permit_digest: [u8; 32],
    pub state: NativeTrashCommitState,
    pub http_status: Option<u16>,
    pub reason: Option<String>,
}

fn check_ordinary_store_file(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "unexpected native trash unknown-commit store file type"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "native trash unknown-commit store cannot be a reparse point"
        );
    }
    Ok(())
}

/// Durable SQLite-backed unknown-commit store (`synchronous=FULL`, WAL).
/// Intentionally NOT `Clone` and NOT `Default`: every armed mutation and
/// ambiguous outcome persists across restarts and blocks blind replay even
/// when a restarted caller generates a fresh `op_id`.
pub struct NativeTrashUnknownCommitStore {
    conn: Connection,
}

impl NativeTrashUnknownCommitStore {
    pub fn open(path: &Path) -> Result<Self> {
        check_ordinary_store_file(path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS native_trash_unknown_commits (
                 op_id TEXT PRIMARY KEY,
                 op TEXT NOT NULL,
                 account TEXT NOT NULL,
                 drive_id TEXT,
                 root_id TEXT NOT NULL,
                 group_id TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 object_id TEXT NOT NULL,
                 object_version TEXT NOT NULL,
                 parent_id TEXT NOT NULL,
                 leaf_etag TEXT NOT NULL,
                 permit_digest BLOB NOT NULL,
                 state TEXT NOT NULL,
                 http_status INTEGER,
                 reason TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_native_trash_unknown_commits_scope_object
                 ON native_trash_unknown_commits(account, root_id, object_id, state);",
        )?;
        Ok(Self { conn })
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<NativeTrashUnknownCommitRecord>> {
        let op_id: String = row.get(0)?;
        let op_raw: String = row.get(1)?;
        let account: String = row.get(2)?;
        let drive_id: Option<String> = row.get(3)?;
        let root_id: String = row.get(4)?;
        let group_id: String = row.get(5)?;
        let origin_raw: String = row.get(6)?;
        let object_id: String = row.get(7)?;
        let object_version: String = row.get(8)?;
        let parent_id: String = row.get(9)?;
        let leaf_etag: String = row.get(10)?;
        let digest_blob: Vec<u8> = row.get(11)?;
        let state_raw: String = row.get(12)?;
        let status_raw: Option<i64> = row.get(13)?;
        let reason: Option<String> = row.get(14)?;
        Ok((|| {
            let permit_digest: [u8; 32] = digest_blob
                .try_into()
                .map_err(|_| anyhow!("corrupted persisted permit digest length"))?;
            let http_status = match status_raw {
                Some(code) => Some(
                    u16::try_from(code)
                        .map_err(|_| anyhow!("corrupted persisted HTTP status code"))?,
                ),
                None => None,
            };
            Ok(NativeTrashUnknownCommitRecord {
                op_id,
                op: parse_scoped_native_trash_op(&op_raw)?,
                account,
                drive_id,
                root_id,
                group_id,
                origin: parse_origin(&origin_raw)?,
                object_id,
                object_version,
                parent_id,
                leaf_etag,
                permit_digest,
                state: NativeTrashCommitState::parse(&state_raw)?,
                http_status,
                reason,
            })
        })())
    }

    pub fn inspect_record(&self, op_id: &str) -> Result<Option<NativeTrashUnknownCommitRecord>> {
        ensure!(valid_op_id(op_id), "invalid native trash operation ID");
        let row = self
            .conn
            .query_row(
                "SELECT op_id, op, account, drive_id, root_id, group_id, origin,
                        object_id, object_version, parent_id, leaf_etag,
                        permit_digest, state, http_status, reason
                 FROM native_trash_unknown_commits
                 WHERE op_id = ?1",
                [op_id],
                Self::row_to_record,
            )
            .optional()?;
        row.transpose()
    }

    pub fn contains_op_id(&self, op_id: &str) -> Result<bool> {
        ensure!(valid_op_id(op_id), "invalid native trash operation ID");
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM native_trash_unknown_commits WHERE op_id = ?1)",
            [op_id],
            |r| r.get::<_, bool>(0),
        )?)
    }

    pub fn has_unresolved_hold_for_object(
        &self,
        account: &str,
        drive_id: Option<&str>,
        root_id: &str,
        object_id: &str,
    ) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM native_trash_unknown_commits
                WHERE account = ?1
                  AND drive_id IS ?2
                  AND root_id = ?3
                  AND object_id = ?4
                  AND state IN ('armed', 'unknown_commit_hold')
            )",
            params![account, drive_id, root_id, object_id],
            |r| r.get::<_, bool>(0),
        )?)
    }

    pub fn unresolved_holds_for_scope(
        &self,
        account: &str,
        drive_id: Option<&str>,
        root_id: &str,
    ) -> Result<Vec<NativeTrashUnknownCommitRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id, op, account, drive_id, root_id, group_id, origin,
                    object_id, object_version, parent_id, leaf_etag,
                    permit_digest, state, http_status, reason
             FROM native_trash_unknown_commits
             WHERE account = ?1
               AND drive_id IS ?2
               AND root_id = ?3
               AND state IN ('armed', 'unknown_commit_hold')
             ORDER BY op_id ASC",
        )?;
        let mut rows = stmt.query(params![account, drive_id, root_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(Self::row_to_record(row)??);
        }
        Ok(out)
    }

    #[cfg(test)]
    fn ensure_not_blocked(
        &self,
        op_id: &str,
        account: &str,
        drive_id: Option<&str>,
        root_id: &str,
        object_id: &str,
    ) -> Result<()> {
        ensure!(valid_op_id(op_id), "invalid native trash operation ID");
        ensure!(
            !self.contains_op_id(op_id)?,
            "duplicate native trash operation ID refused; replay forbidden"
        );
        ensure!(
            !self.has_unresolved_hold_for_object(account, drive_id, root_id, object_id)?,
            "unresolved durable unknown-commit HOLD exists for target object; blind replay forbidden"
        );
        Ok(())
    }

    #[cfg(test)]
    fn arm_before_mutation(&mut self, permit: &NativeTrashAuthorityPermit) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let duplicate_op: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM native_trash_unknown_commits WHERE op_id = ?1)",
            [&permit.op_id],
            |r| r.get(0),
        )?;
        ensure!(
            !duplicate_op,
            "duplicate native trash operation ID refused before arming"
        );
        let unresolved_object: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM native_trash_unknown_commits
                WHERE account = ?1
                  AND drive_id IS ?2
                  AND root_id = ?3
                  AND object_id = ?4
                  AND state IN ('armed', 'unknown_commit_hold')
            )",
            params![
                &permit.account,
                permit.drive_id.as_deref(),
                &permit.root_id,
                &permit.object_id
            ],
            |r| r.get(0),
        )?;
        ensure!(
            !unresolved_object,
            "unresolved durable unknown-commit HOLD exists for target object; refusing to arm replay"
        );
        tx.execute(
            "INSERT INTO native_trash_unknown_commits (
                op_id, op, account, drive_id, root_id, group_id, origin,
                object_id, object_version, parent_id, leaf_etag,
                permit_digest, state, http_status, reason
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, ?14)",
            params![
                &permit.op_id,
                permit.op.as_str(),
                &permit.account,
                permit.drive_id.as_deref(),
                &permit.root_id,
                &permit.group_id,
                origin_str(permit.origin),
                &permit.object_id,
                &permit.object_version,
                &permit.parent_id,
                &permit.leaf_etag,
                &permit.issued_digest[..],
                NativeTrashCommitState::Armed.as_str(),
                "armed_before_provider_dispatch",
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    fn mark_outcome(
        &mut self,
        op_id: &str,
        state: NativeTrashCommitState,
        http_status: Option<u16>,
        reason: Option<&str>,
    ) -> Result<()> {
        ensure!(
            state != NativeTrashCommitState::Armed,
            "cannot transition back to armed state"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE native_trash_unknown_commits
             SET state = ?2, http_status = ?3, reason = ?4
             WHERE op_id = ?1 AND state = 'armed'",
            params![
                op_id,
                state.as_str(),
                http_status.map(i64::from),
                reason,
            ],
        )?;
        ensure!(
            updated == 1,
            "failed to transition armed native trash unknown-commit record"
        );
        tx.commit()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTrashRestoreReceipt {
    pub op_id: String,
    pub root_id: String,
    pub drive_id: Option<String>,
    pub group_id: String,
    pub object_id: String,
    pub previous_version: String,
    pub new_version: String,
    pub parent_id: String,
    pub leaf_etag: String,
    pub name: String,
    pub stored_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTrashPermanentDeleteReceipt {
    pub op_id: String,
    pub root_id: String,
    pub drive_id: Option<String>,
    pub group_id: String,
    pub object_id: String,
    pub deleted_version: String,
    pub parent_id: String,
    pub leaf_etag: String,
    pub absence_proof: [u8; 32],
}

/// Test/fixture-only input for issuing a verified opaque `NativeTrashAuthorityPermit`.
/// Never exported from `google_drive` in production builds.
#[cfg(test)]
pub(super) struct PriorNativeTrashAuthorityInput {
    pub op_id: String,
    pub op: ScopedNativeTrashOp,
    pub expected_account: String,
    pub expected_drive_id: Option<String>,
    pub expected_root_id: String,
    pub expected_group_id: String,
    pub prior_group_id: String,
    pub prior_origin: RecycledGroupOrigin,
    /// Current workspace strategy (e.g. after switching new-item routing).
    /// Existing items retain their own `prior_origin` even when the new-item
    /// route changes.
    pub active_workspace_strategy: RecycleStrategy,
    pub object_id: String,
    pub object_version: String,
    pub parent_id: String,
    pub confirm_irreversible: bool,
}

impl Client {
    fn native_trash_metadata_with_etag(&self, id: &str) -> Result<(NativeTrashItem, Result<String>)> {
        ensure!(
            valid_id(id) && id != "root" && id != "trash",
            "exact native trash object ID required"
        );
        let route = format!("/drive/v3/files/{id}");
        forbid_account_wide_empty_trash(&route)?;
        let fields = format!("{FIELDS},explicitlyTrashed");
        let response =
            self.get_with_refresh(&route, &[("supportsAllDrives", "true"), ("fields", fields.as_str())])?;
        let etag = parse_strict_strong_etag(response.headers());
        let observed: NativeTrashItem = json(response)?;
        validate_metadata(&observed.item)?;
        ensure!(observed.item.id == id, "native trash object ID changed");
        Ok((observed, etag))
    }

    fn native_trash_metadata(&self, id: &str) -> Result<NativeTrashItem> {
        Ok(self.native_trash_metadata_with_etag(id)?.0)
    }

    fn observe_native_trash_member_internal(
        &self,
        scope: &Scope,
        account: &str,
        object_id: &str,
        object_version: &str,
        parent_id: &str,
        require_strict_leaf_etag: bool,
    ) -> Result<(UnqualifiedNativeTrashMember, Vec<NativeTrashItem>, Option<String>)> {
        ensure!(
            valid_id(object_id)
                && valid_id(parent_id)
                && object_id != scope.root_id
                && object_id != "trash"
                && !object_version.is_empty()
                && valid_id(account)
                && self.account_id()? == account,
            "native trash authenticated owner or prior object expectation differs"
        );
        let mut id = object_id.to_owned();
        let mut seen = HashSet::new();
        let mut chain = Vec::new();
        let mut leaf_etag: Option<String> = None;
        for _ in 0..MAX_ANCESTORS {
            ensure!(seen.insert(id.clone()), "cyclic native trash ancestry");
            let (observed, etag_res) = self.native_trash_metadata_with_etag(&id)?;
            ensure!(
                observed.item.drive_id == scope.drive_id,
                "native trash member outside selected drive"
            );
            if chain.is_empty() {
                ensure!(
                    observed.item.trashed
                        && observed.item.version == object_version
                        && observed.item.parents.as_slice() == [parent_id],
                    "native trash prior object/version/parent differs"
                );
                if require_strict_leaf_etag {
                    leaf_etag = Some(etag_res?);
                } else {
                    leaf_etag = etag_res.ok();
                }
            } else {
                ensure!(
                    observed.item.folder(),
                    "native trash ancestor is not a folder"
                );
            }
            let at_root = id == scope.root_id;
            if at_root {
                ensure!(
                    !observed.item.trashed && !observed.explicitly_trashed,
                    "selected root is unavailable or itself trashed"
                );
                chain.push(observed);
                break;
            }
            ensure!(
                observed.item.parents.len() == 1,
                "native trash member lacks an exact parent"
            );
            id = observed.item.parents[0].clone();
            chain.push(observed);
        }
        ensure!(
            chain.last().is_some_and(|v| v.item.id == scope.root_id),
            "native trash ancestry does not reach selected root"
        );
        // Bracket the selected chain in reverse order. Any readback drift holds.
        // This is not a provider transactional snapshot or namespace CAS.
        for (rev_idx, saved) in chain.iter().rev().enumerate() {
            let (readback, readback_etag) = self.native_trash_metadata_with_etag(&saved.item.id)?;
            ensure!(
                readback.same(saved),
                "native trash ancestry changed during readback"
            );
            if require_strict_leaf_etag && rev_idx + 1 == chain.len() {
                let tag = readback_etag?;
                ensure!(
                    leaf_etag.as_deref() == Some(tag.as_str()),
                    "native trash leaf ETag changed during reverse readback"
                );
            }
        }
        ensure!(
            self.account_id()? == account,
            "native trash account changed during readback"
        );
        let stored_bytes = chain
            .first()
            .context("native trash leaf missing")?
            .item
            .size
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()?;
        let mut inherited = false;
        let mut first_explicit = None;
        for saved in chain.iter().rev() {
            if saved.explicitly_trashed && first_explicit.is_none() {
                first_explicit = Some(saved.item.id.clone());
            }
            inherited |= saved.explicitly_trashed;
            ensure!(
                saved.item.trashed == inherited,
                "native trash direct/inherited metadata contradicts selected ancestor chain"
            );
        }
        ensure!(inherited, "native trash explicit ancestor absent");
        let segments = chain
            .iter()
            .rev()
            .map(|saved| {
                let directory = saved.item.folder();
                NativeTrashPathSegment {
                    object_id: saved.item.id.clone(),
                    object_version: saved.item.version.clone(),
                    display_name: saved.item.name.clone(),
                    directory,
                    deleted_or_trashed: saved.item.trashed,
                    explicitly_trashed: Some(saved.explicitly_trashed),
                }
            })
            .collect();
        let observed = UnqualifiedNativeTrashMember {
            root_id: scope.root_id.clone(),
            chain: segments,
            stored_bytes,
            first_explicit_trash_id: Some(
                first_explicit.context("native trash direct ancestor unavailable")?,
            ),
            observation: NativeDeletionObservation::ProviderTrash,
        };
        Ok((observed, chain, leaf_etag))
    }

    pub(super) fn observe_native_trash_member(
        &self,
        scope: &Scope,
        account: &str,
        object_id: &str,
        object_version: &str,
        parent_id: &str,
    ) -> Result<UnqualifiedNativeTrashMember> {
        Ok(self
            .observe_native_trash_member_internal(
                scope,
                account,
                object_id,
                object_version,
                parent_id,
                false,
            )?
            .0)
    }

    fn direct_trashed_children(&self, scope: &Scope, parent: &str) -> Result<Vec<NativeTrashItem>> {
        ensure!(
            valid_id(parent) && parent != "trash",
            "invalid Google Drive trash parent ID"
        );
        let q = format!(
            "'{}' in parents and trashed = true",
            escape_query_literal(parent)?
        );
        let fields = format!("nextPageToken,incompleteSearch,files({FIELDS},explicitlyTrashed)");
        let mut page_token: Option<String> = None;
        let mut tokens = HashSet::new();
        let mut ids = HashSet::new();
        let mut out = Vec::new();
        for _ in 0..MAX_LIST_PAGES {
            let response = self.send_with_retry(RetryPolicy::Read, || {
                let mut request = self.request(Method::GET, "/drive/v3/files")?.query(&[
                    ("q", q.as_str()),
                    ("fields", fields.as_str()),
                    ("pageSize", "1000"),
                    ("spaces", "drive"),
                    ("supportsAllDrives", "true"),
                    ("includeItemsFromAllDrives", "true"),
                ]);
                request = match scope.drive_id.as_deref() {
                    Some(id) => request.query(&[("corpora", "drive"), ("driveId", id)]),
                    None => request.query(&[("corpora", "user")]),
                };
                if let Some(token) = &page_token {
                    request = request.query(&[("pageToken", token)]);
                }
                Ok(request)
            })?;
            let page: NativeTrashPage = json(response)?;
            ensure!(
                !page.incomplete_search,
                "incomplete Google Drive scoped trash listing"
            );
            for entry in page.files {
                validate_metadata(&entry.item)?;
                ensure!(
                    entry.item.trashed
                        && entry.item.drive_id == scope.drive_id
                        && entry.item.parents.as_slice() == [parent]
                        && entry.item.id != parent
                        && entry.item.id != scope.root_id,
                    "Google Drive trashed child outside selected parent or drive"
                );
                ensure!(
                    ids.insert(entry.item.id.clone()),
                    "duplicate Google Drive trashed child ID"
                );
                out.push(entry);
                ensure!(
                    out.len() <= MAX_SCOPED_TRASH_ITEMS,
                    "scoped native trash listing bound exceeded"
                );
            }
            let Some(token) = page.next_page_token else {
                return Ok(out);
            };
            ensure!(
                !token.is_empty()
                    && token.len() <= 4096
                    && token.bytes().all(|b| b.is_ascii_graphic())
                    && tokens.insert(token.clone()),
                "invalid or repeated Google Drive trash page token"
            );
            page_token = Some(token);
        }
        bail!("Google Drive scoped trash listing page limit exceeded")
    }

    /// Enumerate native trashed items strictly inside the selected workspace
    /// root (`scope.root_id`, `scope.drive_id`) for the authenticated account.
    /// Never queries account-wide trash (`trashed = true` without exact parent)
    /// and verifies every discovered member through full ancestor-chain +
    /// reverse readback verification. Bounded by depth, visited-folder cap,
    /// and discovered trashed-member cap.
    pub(super) fn list_selected_scope_trash(
        &self,
        scope: &Scope,
        account: &str,
    ) -> Result<Vec<UnqualifiedNativeTrashMember>> {
        ensure!(
            valid_id(&scope.root_id)
                && scope.root_id != "root"
                && scope.drive_id.as_deref().is_none_or(valid_id)
                && valid_id(account)
                && self.account_id()? == account,
            "scoped native trash listing account or root invalid"
        );
        let root_before = self.native_trash_metadata(&scope.root_id)?;
        ensure!(
            root_before.item.folder()
                && !root_before.item.trashed
                && !root_before.explicitly_trashed
                && root_before.item.drive_id == scope.drive_id,
            "selected root unavailable for scoped native trash listing"
        );
        let mut queue = VecDeque::from([(scope.root_id.clone(), false, 0usize)]);
        let mut visited_folders = HashSet::from([scope.root_id.clone()]);
        let mut seen_members = HashSet::new();
        let mut members = Vec::new();
        while let Some((folder_id, folder_trashed, depth)) = queue.pop_front() {
            ensure!(
                depth <= MAX_ANCESTORS,
                "scoped native trash folder depth exceeded"
            );
            for child in self.direct_trashed_children(scope, &folder_id)? {
                ensure!(
                    seen_members.insert(child.item.id.clone()),
                    "duplicate scoped native trash member"
                );
                let verified = self.observe_native_trash_member(
                    scope,
                    account,
                    &child.item.id,
                    &child.item.version,
                    &folder_id,
                )?;
                if child.item.folder() && visited_folders.insert(child.item.id.clone()) {
                    ensure!(
                        visited_folders.len() <= MAX_SCOPED_VISITED_FOLDERS,
                        "scoped native trash visited-folder bound exceeded"
                    );
                    queue.push_back((child.item.id.clone(), true, depth + 1));
                }
                members.push(verified);
                ensure!(
                    members.len() <= MAX_SCOPED_TRASH_ITEMS,
                    "scoped native trash member bound exceeded"
                );
            }
            if !folder_trashed {
                for live in self.children(scope, &folder_id)? {
                    if live.folder() && visited_folders.insert(live.id.clone()) {
                        ensure!(
                            visited_folders.len() <= MAX_SCOPED_VISITED_FOLDERS,
                            "scoped native trash visited-folder bound exceeded"
                        );
                        queue.push_back((live.id, false, depth + 1));
                    }
                }
            }
        }
        let root_after = self.native_trash_metadata(&scope.root_id)?;
        ensure!(
            root_after.same(&root_before) && self.account_id()? == account,
            "selected root or account drifted during scoped native trash listing"
        );
        Ok(members)
    }

    #[cfg(test)]
    fn verify_empty_folder_subtree_completeness(&self, scope: &Scope, folder_id: &str) -> Result<()> {
        let trashed_children = self.direct_trashed_children(scope, folder_id)?;
        let live_children = self.children(scope, folder_id)?;
        ensure!(
            trashed_children.is_empty() && live_children.is_empty(),
            "refusing recursive Google Drive native trash mutation on non-empty folder"
        );
        Ok(())
    }

    #[cfg(test)]
    fn verify_ancestor_chain_matches(
        expected: &[NativeTrashItem],
        observed: &[NativeTrashItem],
    ) -> Result<()> {
        ensure!(
            expected.len() == observed.len()
                && expected.iter().zip(observed.iter()).all(|(a, b)| a.same(b)),
            "Google Drive native trash ancestor chain drifted"
        );
        Ok(())
    }

    #[cfg(test)]
    fn verify_parent_ancestry_unchanged(
        &self,
        scope: &Scope,
        account: &str,
        expected_parent_chain: &[NativeTrashItem],
    ) -> Result<()> {
        ensure!(
            !expected_parent_chain.is_empty()
                && expected_parent_chain
                    .last()
                    .is_some_and(|root| root.item.id == scope.root_id),
            "expected parent chain does not terminate at selected root"
        );
        for saved in expected_parent_chain {
            let observed = self.native_trash_metadata(&saved.item.id)?;
            ensure!(
                observed.same(saved) && observed.item.drive_id == scope.drive_id,
                "ancestor drifted during post-mutation verification"
            );
        }
        for saved in expected_parent_chain.iter().rev() {
            let observed = self.native_trash_metadata(&saved.item.id)?;
            ensure!(
                observed.same(saved) && observed.item.drive_id == scope.drive_id,
                "ancestor drifted during post-mutation reverse readback"
            );
        }
        ensure!(
            self.account_id()? == account,
            "account drifted during post-mutation ancestor verification"
        );
        Ok(())
    }

    #[cfg(test)]
    fn verify_live_ancestry_reverse(
        &self,
        scope: &Scope,
        account: &str,
        object_id: &str,
        expected_version: &str,
        expected_parent: &str,
        expected_parent_chain: &[NativeTrashItem],
    ) -> Result<()> {
        let mut id = object_id.to_owned();
        let mut seen = HashSet::new();
        let mut chain = Vec::new();
        for _ in 0..MAX_ANCESTORS {
            ensure!(seen.insert(id.clone()), "cyclic restored ancestry");
            let observed = self.native_trash_metadata(&id)?;
            ensure!(
                observed.item.drive_id == scope.drive_id
                    && !observed.item.trashed
                    && !observed.explicitly_trashed,
                "restored object or ancestor is not live in selected drive"
            );
            if chain.is_empty() {
                ensure!(
                    observed.item.version == expected_version
                        && observed.item.parents.as_slice() == [expected_parent],
                    "restored object version or parent drifted on readback"
                );
            } else {
                ensure!(
                    observed.item.folder(),
                    "restored ancestor is not a folder"
                );
            }
            let at_root = id == scope.root_id;
            chain.push(observed);
            if at_root {
                break;
            }
            ensure!(
                chain.last().unwrap().item.parents.len() == 1,
                "restored member lacks single exact parent"
            );
            id = chain.last().unwrap().item.parents[0].clone();
        }
        ensure!(
            chain.last().is_some_and(|v| v.item.id == scope.root_id),
            "restored ancestry does not reach selected root"
        );
        Self::verify_ancestor_chain_matches(expected_parent_chain, &chain[1..])?;
        for saved in chain.iter().rev() {
            ensure!(
                self.native_trash_metadata(&saved.item.id)?.same(saved),
                "restored ancestry drifted during reverse readback"
            );
        }
        ensure!(
            self.account_id()? == account,
            "account drifted during post-restore readback"
        );
        Ok(())
    }

    /// Issue an opaque, non-cloneable, single-use `NativeTrashAuthorityPermit`
    /// strictly from verified authenticated account + `drive_id` + `root_id` +
    /// prior group/origin + exact `object_id`/`object_version` + verified
    /// ancestor chain + exact strong leaf `etag`.
    ///
    /// Synthetic protocol fixture helper only while real isolated Google Drive
    /// account write qualification remains held (`native_recycle_write_qualified: false`).
    #[cfg(test)]
    pub(super) fn issue_native_trash_authority_permit(
        &self,
        scope: &Scope,
        input: &PriorNativeTrashAuthorityInput,
        unknown_commit_store: &NativeTrashUnknownCommitStore,
    ) -> Result<NativeTrashAuthorityPermit> {
        ensure!(
            matches!(
                input.op,
                ScopedNativeTrashOp::Restore | ScopedNativeTrashOp::PermanentDelete
            ),
            "native trash authority permit only covers restore or permanent_delete"
        );
        ensure!(
            valid_op_id(&input.op_id),
            "invalid native trash operation ID"
        );
        ensure!(
            valid_op_id(&input.expected_group_id)
                && valid_op_id(&input.prior_group_id)
                && input.expected_group_id == input.prior_group_id,
            "foreign or invalid native trash logical group ID refused"
        );
        // Existing items retain their own prior origin even after a workspace
        // route switch. A Managed-origin item is NEVER permitted on Google
        // Drive native trash endpoints regardless of active_workspace_strategy.
        let _active_strategy = input.active_workspace_strategy;
        ensure!(
            input.prior_origin == RecycledGroupOrigin::Native,
            "stale or non-native prior recycle origin refused for Google Drive native trash mutation"
        );
        ensure!(
            input.expected_root_id == scope.root_id && input.expected_drive_id == scope.drive_id,
            "Google Drive native trash scope or drive_id drift refused"
        );
        ensure!(
            valid_id(&input.expected_account)
                && valid_id(&scope.root_id)
                && scope.root_id != "root"
                && scope.drive_id.as_deref().is_none_or(valid_id)
                && valid_id(&input.object_id)
                && input.object_id != "root"
                && input.object_id != "trash"
                && input.object_id != scope.root_id
                && valid_id(&input.parent_id)
                && !input.object_version.is_empty(),
            "invalid Google Drive native trash target identity"
        );
        forbid_account_wide_empty_trash(&input.object_id)?;
        if input.op == ScopedNativeTrashOp::PermanentDelete {
            ensure!(
                input.confirm_irreversible,
                "irreversible confirmation required for Google Drive permanent delete"
            );
        }
        unknown_commit_store.ensure_not_blocked(
            &input.op_id,
            &input.expected_account,
            scope.drive_id.as_deref(),
            &scope.root_id,
            &input.object_id,
        )?;
        let (observed, ancestor_chain, leaf_etag) = self.observe_native_trash_member_internal(
            scope,
            &input.expected_account,
            &input.object_id,
            &input.object_version,
            &input.parent_id,
            true,
        )?;
        let leaf_etag = leaf_etag.context("strict strong leaf ETag required")?;
        validate_strict_strong_etag(&leaf_etag)?;
        let leaf = ancestor_chain
            .first()
            .context("native trash leaf missing from ancestor chain")?;
        match input.op {
            ScopedNativeTrashOp::Restore => {
                ensure!(
                    observed.first_explicit_trash_id.as_deref() == Some(input.object_id.as_str())
                        && observed
                            .chain
                            .iter()
                            .rev()
                            .nth(1)
                            .is_some_and(|parent| {
                                parent.object_id == input.parent_id && !parent.deleted_or_trashed
                            }),
                    "cannot restore inherited trashed child before its explicitly trashed ancestor"
                );
                if leaf.item.folder() {
                    self.verify_empty_folder_subtree_completeness(scope, &input.object_id)?;
                }
                let target_folded = leaf.item.name.to_lowercase();
                let active_siblings = self.children(scope, &input.parent_id)?;
                ensure!(
                    !active_siblings
                        .iter()
                        .any(|s| s.name.to_lowercase() == target_folded || s.id == input.object_id),
                    "restore target name or ID is already occupied in live parent"
                );
            }
            ScopedNativeTrashOp::PermanentDelete => {
                if leaf.item.folder() {
                    self.verify_empty_folder_subtree_completeness(scope, &input.object_id)?;
                }
            }
            ScopedNativeTrashOp::ObserveSelectedScope => unreachable!(),
        }
        let digest_input = serde_json::to_vec(&(
            "CS/google-drive-native-trash-authority-permit-v1",
            &input.op_id,
            input.op.as_str(),
            &input.expected_account,
            &scope.drive_id,
            &scope.root_id,
            &input.expected_group_id,
            origin_str(input.prior_origin),
            &input.object_id,
            &input.object_version,
            &input.parent_id,
            &leaf_etag,
            input.confirm_irreversible,
        ))?;
        let issued_digest = *blake3::hash(&digest_input).as_bytes();
        Ok(NativeTrashAuthorityPermit {
            op_id: input.op_id.clone(),
            op: input.op,
            account: input.expected_account.clone(),
            drive_id: scope.drive_id.clone(),
            root_id: scope.root_id.clone(),
            group_id: input.expected_group_id.clone(),
            origin: input.prior_origin,
            object_id: input.object_id.clone(),
            object_version: input.object_version.clone(),
            parent_id: input.parent_id.clone(),
            leaf_etag,
            confirm_irreversible: input.confirm_irreversible,
            issued_digest,
            ancestor_chain,
        })
    }

    /// Workspace-scoped single-member native restore (`PATCH /drive/v3/files/{id}`
    /// with `{"trashed": false}` and MANDATORY strict strong `If-Match`).
    ///
    /// Consumes `NativeTrashAuthorityPermit` by value (single-use), re-verifies
    /// full ancestor chain, leaf ETag, live no-clobber, and folder subtree
    /// completeness BEFORE arming the durable unknown-commit record, dispatches
    /// a single-shot conditional PATCH (zero unconditional writes, zero blind
    /// retries), and re-verifies full live ancestry, parent listing, and folder
    /// subtree completeness AFTER mutation. Any transport error, 5xx, 404,
    /// lost/malformed receipt, or post-mutation drift persists `UnknownCommitHold`.
    // Synthetic protocol actor only. Real-account production writes remain held.
    #[cfg(test)]
    pub(super) fn restore_native_trash_member(
        &self,
        scope: &Scope,
        account: &str,
        permit: NativeTrashAuthorityPermit,
        unknown_commit_store: &mut NativeTrashUnknownCommitStore,
    ) -> Result<NativeTrashRestoreReceipt> {
        ensure!(
            permit.op == ScopedNativeTrashOp::Restore
                && permit.origin == RecycledGroupOrigin::Native
                && permit.account == account
                && permit.root_id == scope.root_id
                && permit.drive_id == scope.drive_id,
            "native trash authority permit does not match restore scope or account"
        );
        validate_strict_strong_etag(&permit.leaf_etag)?;
        let route = format!("/drive/v3/files/{}", permit.object_id);
        forbid_account_wide_empty_trash(&route)?;
        unknown_commit_store.ensure_not_blocked(
            &permit.op_id,
            account,
            scope.drive_id.as_deref(),
            &scope.root_id,
            &permit.object_id,
        )?;
        // Pre-mutation re-verification: leaf ETag is NOT whole-ancestor or
        // subtree CAS, so re-verify full ancestor chain, exact leaf ETag,
        // live no-clobber, and empty-folder subtree completeness right before arming.
        let (observed, current_chain, current_etag) = self.observe_native_trash_member_internal(
            scope,
            account,
            &permit.object_id,
            &permit.object_version,
            &permit.parent_id,
            true,
        )?;
        let current_etag = current_etag.context("strict strong leaf ETag missing on pre-check")?;
        ensure!(
            current_etag == permit.leaf_etag,
            "Google Drive leaf ETag drifted before restore dispatch"
        );
        Self::verify_ancestor_chain_matches(&permit.ancestor_chain, &current_chain)?;
        ensure!(
            observed.first_explicit_trash_id.as_deref() == Some(permit.object_id.as_str())
                && observed
                    .chain
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|parent| {
                        parent.object_id == permit.parent_id && !parent.deleted_or_trashed
                    }),
            "cannot restore inherited trashed child before its explicitly trashed ancestor"
        );
        let leaf = &current_chain[0];
        if leaf.item.folder() {
            self.verify_empty_folder_subtree_completeness(scope, &permit.object_id)?;
        }
        let target_folded = leaf.item.name.to_lowercase();
        let active_siblings = self.children(scope, &permit.parent_id)?;
        ensure!(
            !active_siblings
                .iter()
                .any(|s| s.name.to_lowercase() == target_folded || s.id == permit.object_id),
            "restore target name or ID is already occupied in live parent"
        );

        // Arm durable unknown-commit record BEFORE dispatching provider write.
        unknown_commit_store.arm_before_mutation(&permit)?;

        let fields = format!("{FIELDS},explicitlyTrashed");
        let body = json!({"trashed": false});
        let request = match self.request(Method::PATCH, &route) {
            Ok(req) => req
                .query(&[("supportsAllDrives", "true"), ("fields", fields.as_str())])
                .header(IF_MATCH, permit.leaf_etag.as_str())
                .json(&body),
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    None,
                    Some("request_build_failed_after_arm"),
                )?;
                return Err(err);
            }
        };

        // Single-shot conditional dispatch: never auto-retry across delay without
        // fresh ancestor/ETag verification.
        let response = match self.send_raw(request) {
            Ok(resp) => resp,
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    None,
                    Some("transport_or_timeout_unknown_commit"),
                )?;
                return Err(err.context(
                    "Google Drive native trash restore transport/timeout; held as unknown commit",
                ));
            }
        };

        let status = response.status();
        if status == StatusCode::PRECONDITION_FAILED {
            unknown_commit_store.mark_outcome(
                &permit.op_id,
                NativeTrashCommitState::RejectedPrecondition,
                Some(status.as_u16()),
                Some("leaf_if_match_precondition_failed"),
            )?;
            bail!("Google Drive native trash restore precondition failed (HTTP 412); leaf ETag stale");
        }
        if status == StatusCode::UNAUTHORIZED {
            self.invalidate_cached_token();
        }
        if !status.is_success() {
            let reason = if status == StatusCode::NOT_FOUND {
                "ambiguous_404_on_restore_unknown_commit"
            } else if status.is_server_error() {
                "provider_5xx_unknown_commit"
            } else {
                "provider_non_2xx_unknown_commit"
            };
            unknown_commit_store.mark_outcome(
                &permit.op_id,
                NativeTrashCommitState::UnknownCommitHold,
                Some(status.as_u16()),
                Some(reason),
            )?;
            bail!(
                "Google Drive native trash restore returned HTTP {}; held as unknown commit",
                status.as_u16()
            );
        }

        // Parse receipt & run mandatory post-mutation verification. Any failure
        // transitions to durable UnknownCommitHold without blind replay.
        let post_result: Result<NativeTrashRestoreReceipt> = (|| {
            let restored: NativeTrashItem = json(response)
                .context("Google Drive restore receipt lost or malformed; held as unknown commit")?;
            validate_metadata(&restored.item)?;
            ensure!(
                restored.item.id == permit.object_id
                    && restored.item.drive_id == scope.drive_id
                    && restored.item.parents.as_slice() == [permit.parent_id.as_str()]
                    && restored.item.name == leaf.item.name
                    && !restored.item.trashed
                    && !restored.explicitly_trashed
                    && restored.item.same_content(&leaf.item)
                    && restored.item.version.parse::<u64>()? > leaf.item.version.parse::<u64>()?,
                "Google Drive restore response failed identity, revision or content verification"
            );
            // Re-verify full live ancestry (and parent-chain stability) after restore.
            self.verify_live_ancestry_reverse(
                scope,
                account,
                &restored.item.id,
                &restored.item.version,
                &permit.parent_id,
                &permit.ancestor_chain[1..],
            )?;
            // Re-verify complete live parent listing has no duplicate sibling name
            // and positively contains the restored object.
            let post_siblings = self.children(scope, &permit.parent_id)?;
            ensure!(
                post_siblings.iter().any(|s| s.id == restored.item.id),
                "restored object absent from post-restore live parent listing"
            );
            // Re-verify folder subtree completeness after restore (no racing children).
            if leaf.item.folder() {
                self.verify_empty_folder_subtree_completeness(scope, &permit.object_id)?;
            }
            let stored_bytes = restored
                .item
                .size
                .as_deref()
                .map(str::parse::<u64>)
                .transpose()?;
            Ok(NativeTrashRestoreReceipt {
                op_id: permit.op_id.clone(),
                root_id: scope.root_id.clone(),
                drive_id: scope.drive_id.clone(),
                group_id: permit.group_id.clone(),
                object_id: restored.item.id,
                previous_version: leaf.item.version.clone(),
                new_version: restored.item.version,
                parent_id: permit.parent_id.clone(),
                leaf_etag: permit.leaf_etag.clone(),
                name: restored.item.name,
                stored_bytes,
            })
        })();

        match post_result {
            Ok(receipt) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::Committed,
                    Some(status.as_u16()),
                    None,
                )?;
                Ok(receipt)
            }
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    Some(status.as_u16()),
                    Some("post_restore_verification_or_receipt_failed"),
                )?;
                Err(err)
            }
        }
    }

    /// Workspace-scoped single-member permanent deletion (`DELETE /drive/v3/files/{id}`
    /// with MANDATORY strict strong `If-Match`).
    ///
    /// Consumes `NativeTrashAuthorityPermit` by value (single-use), re-verifies
    /// full ancestor chain, exact leaf ETag, and folder subtree completeness
    /// BEFORE arming the durable unknown-commit record, dispatches a single-shot
    /// conditional DELETE (zero unconditional writes, zero blind retries), and
    /// requires exact before/after object & scope proof (positive terminal
    /// 2xx DELETE status + HTTP 404 absence readback + intact parent-to-root
    /// ancestor chain reverse readback + complete parent listings excluding the
    /// object). A bare 404 on DELETE itself is NEVER accepted as proven deletion
    /// and holds as `UnknownCommitHold`. NEVER calls `emptyTrash`.
    // Synthetic protocol actor only. Real-account production writes remain held.
    #[cfg(test)]
    pub(super) fn permanently_delete_native_trash_member(
        &self,
        scope: &Scope,
        account: &str,
        permit: NativeTrashAuthorityPermit,
        unknown_commit_store: &mut NativeTrashUnknownCommitStore,
    ) -> Result<NativeTrashPermanentDeleteReceipt> {
        ensure!(
            permit.op == ScopedNativeTrashOp::PermanentDelete
                && permit.confirm_irreversible
                && permit.origin == RecycledGroupOrigin::Native
                && permit.account == account
                && permit.root_id == scope.root_id
                && permit.drive_id == scope.drive_id,
            "native trash authority permit does not match permanent delete scope, confirmation, or account"
        );
        validate_strict_strong_etag(&permit.leaf_etag)?;
        let route = format!("/drive/v3/files/{}", permit.object_id);
        forbid_account_wide_empty_trash(&route)?;
        unknown_commit_store.ensure_not_blocked(
            &permit.op_id,
            account,
            scope.drive_id.as_deref(),
            &scope.root_id,
            &permit.object_id,
        )?;
        // Pre-mutation re-verification: leaf ETag is NOT whole-ancestor or
        // subtree CAS, so re-verify full ancestor chain, exact leaf ETag, and
        // empty-folder subtree completeness right before arming.
        let (_observed, current_chain, current_etag) = self.observe_native_trash_member_internal(
            scope,
            account,
            &permit.object_id,
            &permit.object_version,
            &permit.parent_id,
            true,
        )?;
        let current_etag = current_etag.context("strict strong leaf ETag missing on pre-check")?;
        ensure!(
            current_etag == permit.leaf_etag,
            "Google Drive leaf ETag drifted before permanent delete dispatch"
        );
        Self::verify_ancestor_chain_matches(&permit.ancestor_chain, &current_chain)?;
        let leaf = &current_chain[0];
        if leaf.item.folder() {
            self.verify_empty_folder_subtree_completeness(scope, &permit.object_id)?;
        }

        // Arm durable unknown-commit record BEFORE dispatching provider write.
        unknown_commit_store.arm_before_mutation(&permit)?;

        let request = match self.request(Method::DELETE, &route) {
            Ok(req) => req
                .query(&[("supportsAllDrives", "true")])
                .header(IF_MATCH, permit.leaf_etag.as_str()),
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    None,
                    Some("request_build_failed_after_arm"),
                )?;
                return Err(err);
            }
        };

        // Single-shot conditional dispatch: never auto-retry across unknown state.
        let response = match self.send_raw(request) {
            Ok(resp) => resp,
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    None,
                    Some("transport_or_timeout_unknown_commit"),
                )?;
                return Err(err.context(
                    "Google Drive native trash permanent delete transport/timeout; held as unknown commit",
                ));
            }
        };

        let status = response.status();
        if status == StatusCode::PRECONDITION_FAILED {
            unknown_commit_store.mark_outcome(
                &permit.op_id,
                NativeTrashCommitState::RejectedPrecondition,
                Some(status.as_u16()),
                Some("leaf_if_match_precondition_failed"),
            )?;
            bail!("Google Drive native trash permanent delete precondition failed (HTTP 412); leaf ETag stale");
        }
        if status == StatusCode::UNAUTHORIZED {
            self.invalidate_cached_token();
        }
        if !status.is_success() {
            // A bare HTTP 404 on DELETE is NEVER treated as proven permanent
            // deletion (could be lost access, wrong scope, or concurrent drift).
            let reason = if status == StatusCode::NOT_FOUND {
                "ambiguous_404_on_delete_requires_before_after_reconcile"
            } else if status.is_server_error() {
                "provider_5xx_unknown_commit"
            } else {
                "provider_non_2xx_unknown_commit"
            };
            unknown_commit_store.mark_outcome(
                &permit.op_id,
                NativeTrashCommitState::UnknownCommitHold,
                Some(status.as_u16()),
                Some(reason),
            )?;
            bail!(
                "Google Drive native trash permanent delete returned HTTP {}; held as unknown commit",
                status.as_u16()
            );
        }

        // Exact before/after object & scope proof:
        // 1. Direct GET returns exact HTTP 404 (not merely inaccessible scope).
        // 2. Full parent-to-root ancestor chain still matches pre-mutation chain
        //    in forward AND reverse readback under the same authenticated account.
        // 3. Complete parent listings (both trashed and live, incompleteSearch=false)
        //    positively exclude the deleted object_id.
        let post_result: Result<NativeTrashPermanentDeleteReceipt> = (|| {
            ensure!(
                !self.exists_id(&permit.object_id)?,
                "Google Drive permanent delete absence readback failed: object still exists"
            );
            self.verify_parent_ancestry_unchanged(scope, account, &permit.ancestor_chain[1..])?;
            let trashed_in_parent = self.direct_trashed_children(scope, &permit.parent_id)?;
            let live_in_parent = self.children(scope, &permit.parent_id)?;
            ensure!(
                !trashed_in_parent.iter().any(|c| c.item.id == permit.object_id)
                    && !live_in_parent.iter().any(|c| c.id == permit.object_id),
                "deleted object still appears in parent listing after permanent delete"
            );
            let proof_bytes = serde_json::to_vec(&(
                "CS/google-drive-native-permanent-delete-v2",
                account,
                &scope.root_id,
                &scope.drive_id,
                &permit.group_id,
                &permit.op_id,
                &permit.object_id,
                &permit.object_version,
                &permit.parent_id,
                &permit.leaf_etag,
                &permit.issued_digest[..],
            ))?;
            let absence_proof = *blake3::hash(&proof_bytes).as_bytes();
            Ok(NativeTrashPermanentDeleteReceipt {
                op_id: permit.op_id.clone(),
                root_id: scope.root_id.clone(),
                drive_id: scope.drive_id.clone(),
                group_id: permit.group_id.clone(),
                object_id: permit.object_id.clone(),
                deleted_version: permit.object_version.clone(),
                parent_id: permit.parent_id.clone(),
                leaf_etag: permit.leaf_etag.clone(),
                absence_proof,
            })
        })();

        match post_result {
            Ok(receipt) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::Committed,
                    Some(status.as_u16()),
                    None,
                )?;
                Ok(receipt)
            }
            Err(err) => {
                unknown_commit_store.mark_outcome(
                    &permit.op_id,
                    NativeTrashCommitState::UnknownCommitHold,
                    Some(status.as_u16()),
                    Some("post_delete_before_after_scope_proof_failed"),
                )?;
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod scoped_native_recycle_tests {
    use super::*;
    use axum::{
        body::Bytes,
        extract::{Query, State},
        http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
        response::{IntoResponse, Response},
        Json, Router,
    };
    use protocol_digest::{Digest, Md5, Sha256};
    use serde_json::Value;
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
    };

    const TEST_ROOT: &str = "my_drive_root";
    const TEST_ACCOUNT: &str = "acct-same-user-01";
    const GROUP_A: &str = "11111111111111111111111111111111";
    const GROUP_FOREIGN: &str = "99999999999999999999999999999999";

    #[derive(Clone, Debug)]
    enum EtagMode {
        StrongVersion,
        Missing,
        Custom(String),
        Duplicate,
    }

    #[derive(Clone, Debug)]
    enum WriteFault {
        Status(StatusCode),
        MalformedReceipt200,
        MutateVersionBeforeCheck(String),
        DriftParentOnSuccess {
            ancestor_id: String,
            new_parent: String,
        },
        InjectRacingChildOnSuccess {
            parent_id: String,
            child_id: String,
            child_name: String,
        },
    }

    struct MockDrive {
        account: String,
        files: BTreeMap<String, Value>,
        content: BTreeMap<String, Vec<u8>>,
        writes: usize,
        deletes: usize,
        unconditional_writes: usize,
        empty_trash_hits: usize,
        requests: Vec<(Method, String)>,
        drift_on_nth_get: Option<(String, usize)>,
        etag_overrides: BTreeMap<String, EtagMode>,
        incomplete_search_parents: BTreeSet<String>,
        next_write_fault: Option<WriteFault>,
    }

    impl Default for MockDrive {
        fn default() -> Self {
            Self {
                account: String::new(),
                files: BTreeMap::new(),
                content: BTreeMap::new(),
                writes: 0,
                deletes: 0,
                unconditional_writes: 0,
                empty_trash_hits: 0,
                requests: Vec::new(),
                drift_on_nth_get: None,
                etag_overrides: BTreeMap::new(),
                incomplete_search_parents: BTreeSet::new(),
                next_write_fault: None,
            }
        }
    }

    impl MockDrive {
        fn new() -> Self {
            let mut d = Self {
                account: TEST_ACCOUNT.to_owned(),
                ..Self::default()
            };
            d.insert_folder(TEST_ROOT, "", "My Drive", None);
            d
        }

        fn insert_folder(&mut self, id: &str, parent: &str, name: &str, drive_id: Option<&str>) {
            let mut v = json!({
                "id": id,
                "name": name,
                "mimeType": super::super::FOLDER,
                "version": "1",
                "trashed": false,
                "explicitlyTrashed": false,
                "parents": if parent.is_empty() { json!([]) } else { json!([parent]) }
            });
            if let Some(did) = drive_id {
                v["driveId"] = json!(did);
            }
            assert!(self.files.insert(id.to_owned(), v).is_none());
        }

        fn insert_file(
            &mut self,
            id: &str,
            parent: &str,
            name: &str,
            bytes: &[u8],
            drive_id: Option<&str>,
        ) {
            let mut v = json!({
                "id": id,
                "name": name,
                "mimeType": "application/octet-stream",
                "version": "1",
                "trashed": false,
                "explicitlyTrashed": false,
                "parents": [parent],
                "size": bytes.len().to_string(),
                "sha256Checksum": hex::encode(Sha256::digest(bytes)),
                "md5Checksum": hex::encode(Md5::digest(bytes))
            });
            if let Some(did) = drive_id {
                v["driveId"] = json!(did);
            }
            assert!(self.files.insert(id.to_owned(), v).is_none());
            self.content.insert(id.to_owned(), bytes.to_vec());
        }

        fn bump(&mut self, id: &str) -> &mut Value {
            let entry = self.files.get_mut(id).unwrap();
            let v: u64 = entry["version"].as_str().unwrap().parse().unwrap();
            entry["version"] = json!((v + 1).to_string());
            entry
        }

        fn mark_trashed(&mut self, id: &str, explicit: bool) {
            let entry = self.bump(id);
            entry["trashed"] = json!(true);
            entry["explicitlyTrashed"] = json!(explicit);
        }

        fn version(&self, id: &str) -> String {
            self.files[id]["version"].as_str().unwrap().to_owned()
        }
    }

    async fn mock_api(
        State(state): State<Arc<Mutex<MockDrive>>>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        Query(q): Query<BTreeMap<String, String>>,
        body: Bytes,
    ) -> Response {
        let mut d = state.lock().unwrap();
        let path = uri.path().to_owned();
        d.requests.push((method.clone(), path.clone()));

        if path == "/drive/v3/about" {
            return Json(json!({"user": {"permissionId": d.account}})).into_response();
        }
        if path.eq_ignore_ascii_case("/drive/v3/files/trash") {
            d.empty_trash_hits += 1;
            return StatusCode::FORBIDDEN.into_response();
        }
        let Some(suffix) = path.strip_prefix("/drive/v3/files") else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let id = suffix.trim_start_matches('/');
        match method {
            Method::GET => {
                if id.is_empty() {
                    let query = q.get("q").map(String::as_str).unwrap_or("");
                    if !query.contains("in parents") {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    let parent = query.split('\'').nth(1).unwrap_or("");
                    let want_trashed = query.contains("trashed = true");
                    let incomplete = d.incomplete_search_parents.contains(parent);
                    let items: Vec<Value> = d
                        .files
                        .values()
                        .filter(|f| {
                            f["parents"][0].as_str() == Some(parent)
                                && f["trashed"].as_bool() == Some(want_trashed)
                        })
                        .cloned()
                        .collect();
                    return Json(json!({
                        "files": items,
                        "incompleteSearch": incomplete
                    }))
                    .into_response();
                }
                if let Some((target, remaining)) = d.drift_on_nth_get.as_mut() {
                    if target == id {
                        *remaining -= 1;
                        if *remaining == 0 {
                            d.drift_on_nth_get = None;
                            d.bump(id)["parents"] = json!(["workspace_b"]);
                        }
                    }
                }
                let Some(file) = d.files.get(id).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let mode = d
                    .etag_overrides
                    .get(id)
                    .cloned()
                    .unwrap_or(EtagMode::StrongVersion);
                let mut resp = Json(file.clone()).into_response();
                match mode {
                    EtagMode::StrongVersion => {
                        let etag = format!("\"{}\"", file["version"].as_str().unwrap());
                        resp.headers_mut()
                            .insert(ETAG, HeaderValue::from_str(&etag).unwrap());
                    }
                    EtagMode::Missing => {}
                    EtagMode::Custom(raw) => {
                        resp.headers_mut()
                            .insert(ETAG, HeaderValue::from_str(&raw).unwrap());
                    }
                    EtagMode::Duplicate => {
                        resp.headers_mut()
                            .append(ETAG, HeaderValue::from_static("\"1\""));
                        resp.headers_mut()
                            .append(ETAG, HeaderValue::from_static("\"2\""));
                    }
                }
                resp
            }
            Method::PATCH => {
                let if_match = headers.get("if-match").and_then(|v| v.to_str().ok());
                if if_match.is_none_or(|t| validate_strict_strong_etag(t).is_err()) {
                    d.unconditional_writes += 1;
                    return StatusCode::PRECONDITION_REQUIRED.into_response();
                }
                let fault = d.next_write_fault.take();
                if let Some(WriteFault::Status(code)) = fault {
                    return code.into_response();
                }
                if let Some(WriteFault::MutateVersionBeforeCheck(ref target_id)) = fault {
                    d.bump(target_id);
                }
                let Some(existing) = d.files.get(id).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let expected_etag = format!("\"{}\"", existing["version"].as_str().unwrap());
                if if_match != Some(expected_etag.as_str()) {
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
                let patch: Value = serde_json::from_slice(&body).unwrap();
                d.writes += 1;
                let updated = d.bump(id);
                if let Some(trashed) = patch.get("trashed").and_then(Value::as_bool) {
                    updated["trashed"] = json!(trashed);
                    updated["explicitlyTrashed"] = json!(trashed);
                }
                let out = updated.clone();
                match fault {
                    Some(WriteFault::MalformedReceipt200) => {
                        return (StatusCode::OK, "{\"id\":\"truncated").into_response();
                    }
                    Some(WriteFault::DriftParentOnSuccess {
                        ancestor_id,
                        new_parent,
                    }) => {
                        d.bump(&ancestor_id)["parents"] = json!([new_parent]);
                    }
                    Some(WriteFault::InjectRacingChildOnSuccess {
                        parent_id,
                        child_id,
                        child_name,
                    }) => {
                        d.insert_file(&child_id, &parent_id, &child_name, b"racing", None);
                    }
                    _ => {}
                }
                let etag = format!("\"{}\"", out["version"].as_str().unwrap());
                ([("etag", etag)], Json(out)).into_response()
            }
            Method::DELETE => {
                let if_match = headers.get("if-match").and_then(|v| v.to_str().ok());
                if if_match.is_none_or(|t| validate_strict_strong_etag(t).is_err()) {
                    d.unconditional_writes += 1;
                    return StatusCode::PRECONDITION_REQUIRED.into_response();
                }
                let fault = d.next_write_fault.take();
                if let Some(WriteFault::Status(code)) = fault {
                    return code.into_response();
                }
                if let Some(WriteFault::MutateVersionBeforeCheck(ref target_id)) = fault {
                    d.bump(target_id);
                }
                let Some(existing) = d.files.get(id).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let expected_etag = format!("\"{}\"", existing["version"].as_str().unwrap());
                if if_match != Some(expected_etag.as_str()) {
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
                d.writes += 1;
                d.deletes += 1;
                d.files.remove(id);
                d.content.remove(id);
                if let Some(WriteFault::DriftParentOnSuccess {
                    ancestor_id,
                    new_parent,
                }) = fault
                {
                    d.bump(&ancestor_id)["parents"] = json!([new_parent]);
                }
                StatusCode::NO_CONTENT.into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    struct ScopedFixture {
        _rt: tokio::runtime::Runtime,
        client: Client,
        state: Arc<Mutex<MockDrive>>,
    }

    impl ScopedFixture {
        fn new() -> Self {
            let state = Arc::new(Mutex::new(MockDrive::new()));
            let app = Router::new().fallback(mock_api).with_state(state.clone());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self {
                _rt: rt,
                client: Client::for_test(&base),
                state,
            }
        }
    }

    fn op_hex(n: u8) -> String {
        format!("{n:032x}")
    }

    fn input_for(
        op_id: u8,
        op: ScopedNativeTrashOp,
        object_id: &str,
        object_version: String,
        parent_id: &str,
        confirm_irreversible: bool,
    ) -> PriorNativeTrashAuthorityInput {
        PriorNativeTrashAuthorityInput {
            op_id: op_hex(op_id),
            op,
            expected_account: TEST_ACCOUNT.into(),
            expected_drive_id: None,
            expected_root_id: "workspace_a".into(),
            expected_group_id: GROUP_A.into(),
            prior_group_id: GROUP_A.into(),
            prior_origin: RecycledGroupOrigin::Native,
            active_workspace_strategy: RecycleStrategy::NativeProvider,
            object_id: object_id.into(),
            object_version,
            parent_id: parent_id.into(),
            confirm_irreversible,
        }
    }

    #[test]
    fn exposed_native_mutation_wrappers_hold_before_any_provider_or_owner_io() -> Result<()> {
        // Preserves Dot's 056f86dd hold: even with a valid opaque single-use
        // permit and a durable unknown-commit store, production OwnerObservation
        // wrappers hold BEFORE any owner qualification or provider I/O.
        struct ForbiddenOwnerRead;
        impl cloudsync_base::processor_family::sealed::VerifiedWorkspaceFamilySealed for ForbiddenOwnerRead {}
        impl cloudsync_base::processor_family::VerifiedWorkspaceFamily for ForbiddenOwnerRead {
            fn require_cloudsync(&self) -> Result<()> {
                panic!("unqualified write entered owner qualification")
            }
            fn verify_workspace(
                &self,
                _: &cloudsync_base::model::Workspace,
                _: &cloudsync_base::storage_config::Config,
            ) -> Result<()> {
                panic!("unqualified write entered owner qualification")
            }
            fn verify_workspace_readonly(
                &self,
                _: &cloudsync_base::model::Workspace,
                _: &cloudsync_base::storage_config::Config,
            ) -> Result<()> {
                panic!("unqualified write entered owner qualification")
            }
            fn was_fresh_enrollment(&self) -> bool {
                panic!("unqualified write entered owner qualification")
            }
        }
        let f = ScopedFixture::new();
        {
            let mut d = f.state.lock().unwrap();
            d.insert_folder("workspace_a", TEST_ROOT, "Workspace A", None);
            d.insert_file("old", "workspace_a", "same.txt", b"old bytes", None);
            d.mark_trashed("old", true);
        }
        let scope = Scope {
            root_id: "workspace_a".into(),
            drive_id: None,
        };
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        std::fs::create_dir(&root)?;
        let workspace = cloudsync_base::model::Workspace::open(&root, &dir.path().join("state"))?;
        let config: cloudsync_base::storage_config::Config = serde_json::from_value(json!({
            "backend": "google-drive",
            "processor_family": "cloudsync",
            "options": {"root_id": "workspace_a"}
        }))?;
        let mut store =
            NativeTrashUnknownCommitStore::open(&dir.path().join("unknown-commits.db"))?;
        let ver = f.state.lock().unwrap().version("old");
        let restore_permit = f.client.issue_native_trash_authority_permit(
            &scope,
            &input_for(91, ScopedNativeTrashOp::Restore, "old", ver.clone(), "workspace_a", false),
            &store,
        )?;
        let delete_permit = f.client.issue_native_trash_authority_permit(
            &scope,
            &input_for(92, ScopedNativeTrashOp::PermanentDelete, "old", ver, "workspace_a", true),
            &store,
        )?;
        let owner = super::super::OwnerObservation {
            workspace: &workspace,
            scope: &scope,
            account: TEST_ACCOUNT,
            client: &f.client,
        };
        let (before_files, before_content, before_requests) = {
            let d = f.state.lock().unwrap();
            (d.files.clone(), d.content.clone(), d.requests.len())
        };
        assert!(owner
            .restore_native_trash_member(&ForbiddenOwnerRead, &config, restore_permit, &mut store)
            .is_err());
        assert!(owner
            .permanently_delete_native_trash_member(
                &ForbiddenOwnerRead,
                &config,
                delete_permit,
                &mut store
            )
            .is_err());
        assert!(!store.contains_op_id(&op_hex(91))?);
        assert!(!store.contains_op_id(&op_hex(92))?);
        let d = f.state.lock().unwrap();
        assert_eq!(d.requests.len(), before_requests);
        assert_eq!(d.writes, 0);
        assert_eq!(d.deletes, 0);
        assert_eq!(d.unconditional_writes, 0);
        assert_eq!(d.empty_trash_hits, 0);
        assert_eq!(d.files, before_files);
        assert_eq!(d.content, before_content);
        Ok(())
    }

    /// Isolated loopback HTTP/protocol fixture for same-account Workspace A vs
    /// Workspace B. Covers:
    /// - scoped listing isolation (Workspace B never visible or touched)
    /// - strict emptyTrash prohibition
    /// - foreign account, foreign group, foreign parent, foreign scope/drive
    /// - same-name live conflict (no-clobber)
    /// - ancestor drift (reverse readback, pre-dispatch, post-mutation)
    /// - subtree completeness (non-empty folder restore/delete refused,
    ///   incompleteSearch refused, racing child detected post-restore)
    /// - strict leaf ETag / If-Match (missing/empty/wildcard/weak/unknown/duplicate
    ///   refused with 0 unconditional writes; stale ETag fails with 412)
    /// - old route switch (Native item retained across Managed switch; Managed
    ///   origin refused even when switched to Native)
    ///
    /// NOTE: Proves local protocol/fixture gating only; real isolated Google
    /// Drive account qualification remains held (`native_recycle_write_qualified: false`).
    #[test]
    fn workspace_a_and_b_same_account_scoped_native_recycle_authority_and_isolation() -> Result<()> {
        let f = ScopedFixture::new();
        {
            let mut d = f.state.lock().unwrap();
            d.insert_folder("workspace_a", TEST_ROOT, "WorkspaceA", None);
            d.insert_folder("workspace_b", TEST_ROOT, "WorkspaceB", None);
            // Workspace A items
            d.insert_file("a_restore", "workspace_a", "restore_me.txt", b"payload-a-restore", None);
            d.insert_file("a_purge", "workspace_a", "purge_me.txt", b"payload-a-purge", None);
            d.insert_folder("a_trashed_dir", "workspace_a", "old_dir", None);
            d.insert_file("a_inherited", "a_trashed_dir", "child.txt", b"payload-a-child", None);
            d.insert_folder("a_empty_dir", "workspace_a", "empty_dir", None);
            d.insert_file("a_collide_live", "workspace_a", "busy.txt", b"live-occupant", None);
            d.insert_file("a_collide_trash", "workspace_a", "BUSY.TXT", b"trashed-old", None);
            d.insert_file("a_route_native", "workspace_a", "old_native.txt", b"old-native", None);
            d.mark_trashed("a_restore", true);
            d.mark_trashed("a_purge", true);
            d.mark_trashed("a_trashed_dir", true);
            d.mark_trashed("a_inherited", false);
            d.mark_trashed("a_empty_dir", true);
            d.mark_trashed("a_collide_trash", true);
            d.mark_trashed("a_route_native", true);
            // Workspace B items (same account, separate selected root)
            d.insert_file("b_trash", "workspace_b", "restore_me.txt", b"payload-b-trash", None);
            d.insert_file("b_live", "workspace_b", "live_b.txt", b"payload-b-live", None);
            d.mark_trashed("b_trash", true);
        }

        let b_snapshot_files: BTreeMap<String, Value> = {
            let d = f.state.lock().unwrap();
            ["workspace_b", "b_trash", "b_live"]
                .into_iter()
                .map(|id| (id.to_owned(), d.files[id].clone()))
                .collect()
        };
        let b_snapshot_content: BTreeMap<String, Vec<u8>> = {
            let d = f.state.lock().unwrap();
            ["b_trash", "b_live"]
                .into_iter()
                .map(|id| (id.to_owned(), d.content[id].clone()))
                .collect()
        };

        let scope_a = Scope {
            root_id: "workspace_a".into(),
            drive_id: None,
        };
        let dir = tempfile::tempdir()?;
        let mut store = NativeTrashUnknownCommitStore::open(&dir.path().join("commits.db"))?;
        let ver = |id: &str| f.state.lock().unwrap().version(id);

        // 1. Scoped listing sees ONLY Workspace A's trashed items, never Workspace B's.
        let listed = f.client.list_selected_scope_trash(&scope_a, TEST_ACCOUNT)?;
        let listed_ids: BTreeSet<String> = listed
            .iter()
            .map(|m| m.chain.last().unwrap().object_id.clone())
            .collect();
        assert_eq!(
            listed_ids,
            BTreeSet::from([
                "a_restore".into(),
                "a_purge".into(),
                "a_trashed_dir".into(),
                "a_inherited".into(),
                "a_empty_dir".into(),
                "a_collide_trash".into(),
                "a_route_native".into(),
            ])
        );
        assert!(!listed_ids.contains("b_trash"));

        // 2. Account-wide emptyTrash and unknown ops are strictly rejected.
        for bad_op in [
            "emptyTrash",
            "empty_trash",
            "empty-trash",
            "/drive/v3/files/trash",
            "purge_all_account",
            "",
        ] {
            assert!(
                parse_scoped_native_trash_op(bad_op).is_err(),
                "expected reject for {bad_op}"
            );
        }

        // 3. Negative authority checks: 0 writes & 0 unconditional writes.
        let writes_before_neg = f.state.lock().unwrap().writes;

        // 3a. Foreign account
        let mut foreign_acct = input_for(
            1,
            ScopedNativeTrashOp::Restore,
            "a_restore",
            ver("a_restore"),
            "workspace_a",
            false,
        );
        foreign_acct.expected_account = "other-account-99".into();
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &foreign_acct, &store)
            .is_err());

        // 3b. Foreign logical group
        let mut foreign_group = input_for(
            2,
            ScopedNativeTrashOp::Restore,
            "a_restore",
            ver("a_restore"),
            "workspace_a",
            false,
        );
        foreign_group.prior_group_id = GROUP_FOREIGN.into();
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &foreign_group, &store)
            .is_err());

        // 3c. Foreign parent / foreign Workspace B object under Workspace A scope
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    3,
                    ScopedNativeTrashOp::PermanentDelete,
                    "b_trash",
                    ver("b_trash"),
                    "workspace_b",
                    true,
                ),
                &store,
            )
            .is_err());
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    4,
                    ScopedNativeTrashOp::Restore,
                    "a_restore",
                    ver("a_restore"),
                    "workspace_b",
                    false,
                ),
                &store,
            )
            .is_err());

        // 3d. Scope & drive_id drift
        let mut wrong_root = input_for(
            5,
            ScopedNativeTrashOp::Restore,
            "a_restore",
            ver("a_restore"),
            "workspace_a",
            false,
        );
        wrong_root.expected_root_id = "workspace_b".into();
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &wrong_root, &store)
            .is_err());
        let mut wrong_drive = input_for(
            6,
            ScopedNativeTrashOp::PermanentDelete,
            "a_purge",
            ver("a_purge"),
            "workspace_a",
            true,
        );
        wrong_drive.expected_drive_id = Some("shared-drive-9".into());
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &wrong_drive, &store)
            .is_err());

        // 3e. Wrong version & missing irreversible confirmation
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    7,
                    ScopedNativeTrashOp::Restore,
                    "a_restore",
                    "999".into(),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    8,
                    ScopedNativeTrashOp::PermanentDelete,
                    "a_purge",
                    ver("a_purge"),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());

        // 3f. Same-name conflict (case-insensitive no-clobber)
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    9,
                    ScopedNativeTrashOp::Restore,
                    "a_collide_trash",
                    ver("a_collide_trash"),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());

        // 3g. Inherited child cannot restore before explicitly trashed parent
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    10,
                    ScopedNativeTrashOp::Restore,
                    "a_inherited",
                    ver("a_inherited"),
                    "a_trashed_dir",
                    false,
                ),
                &store,
            )
            .is_err());

        // 3h. Subtree completeness: non-empty folder refuses BOTH restore AND permanent delete!
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    11,
                    ScopedNativeTrashOp::Restore,
                    "a_trashed_dir",
                    ver("a_trashed_dir"),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    12,
                    ScopedNativeTrashOp::PermanentDelete,
                    "a_trashed_dir",
                    ver("a_trashed_dir"),
                    "workspace_a",
                    true,
                ),
                &store,
            )
            .is_err());

        // 3i. Subtree completeness: incompleteSearch=true refuses folder restore & delete!
        f.state
            .lock()
            .unwrap()
            .incomplete_search_parents
            .insert("a_empty_dir".into());
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    13,
                    ScopedNativeTrashOp::Restore,
                    "a_empty_dir",
                    ver("a_empty_dir"),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    14,
                    ScopedNativeTrashOp::PermanentDelete,
                    "a_empty_dir",
                    ver("a_empty_dir"),
                    "workspace_a",
                    true,
                ),
                &store,
            )
            .is_err());
        f.state
            .lock()
            .unwrap()
            .incomplete_search_parents
            .remove("a_empty_dir");

        // 3j. Old route switch: Managed-origin item refused even when active route is NativeProvider
        let mut managed_origin = input_for(
            15,
            ScopedNativeTrashOp::Restore,
            "a_restore",
            ver("a_restore"),
            "workspace_a",
            false,
        );
        managed_origin.prior_origin = RecycledGroupOrigin::Managed;
        managed_origin.active_workspace_strategy = RecycleStrategy::NativeProvider;
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &managed_origin, &store)
            .is_err());

        // 3k. Strict leaf ETag enforcement: missing, empty, wildcard, weak, unknown, duplicate
        for (idx, bad_mode) in [
            EtagMode::Missing,
            EtagMode::Custom("\"\"".into()),
            EtagMode::Custom("*".into()),
            EtagMode::Custom("\"*\"".into()),
            EtagMode::Custom("W/\"2\"".into()),
            EtagMode::Custom("\"unknown\"".into()),
            EtagMode::Duplicate,
        ]
        .into_iter()
        .enumerate()
        {
            f.state
                .lock()
                .unwrap()
                .etag_overrides
                .insert("a_restore".into(), bad_mode);
            assert!(
                f.client
                    .issue_native_trash_authority_permit(
                        &scope_a,
                        &input_for(
                            20 + idx as u8,
                            ScopedNativeTrashOp::Restore,
                            "a_restore",
                            ver("a_restore"),
                            "workspace_a",
                            false,
                        ),
                        &store,
                    )
                    .is_err(),
                "invalid ETag case {idx} must be refused before any write"
            );
        }
        f.state.lock().unwrap().etag_overrides.remove("a_restore");

        // 3l. Reverse readback ancestor drift during preflight refuses before any write
        f.state.lock().unwrap().drift_on_nth_get = Some(("a_trashed_dir".into(), 2));
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    30,
                    ScopedNativeTrashOp::PermanentDelete,
                    "a_inherited",
                    ver("a_inherited"),
                    "a_trashed_dir",
                    true,
                ),
                &store,
            )
            .is_err());
        {
            let mut d = f.state.lock().unwrap();
            d.files.get_mut("a_trashed_dir").unwrap()["parents"] = json!(["workspace_a"]);
        }

        // 3m. Ancestor drift BETWEEN permit issuance and dispatch refuses BEFORE write (0 writes!)
        let drift_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                31,
                ScopedNativeTrashOp::PermanentDelete,
                "a_inherited",
                ver("a_inherited"),
                "a_trashed_dir",
                true,
            ),
            &store,
        )?;
        {
            let mut d = f.state.lock().unwrap();
            d.bump("a_trashed_dir")["parents"] = json!(["workspace_b"]);
        }
        assert!(f
            .client
            .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, drift_permit, &mut store)
            .is_err());
        {
            let mut d = f.state.lock().unwrap();
            d.files.get_mut("a_trashed_dir").unwrap()["parents"] = json!(["workspace_a"]);
        }
        assert_eq!(f.state.lock().unwrap().writes, writes_before_neg);
        assert_eq!(f.state.lock().unwrap().unconditional_writes, 0);

        // 4. Stale ETag on server at dispatch time returns HTTP 412 (0 unconditional writes, op_id burned)
        let stale_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x30,
                ScopedNativeTrashOp::Restore,
                "a_restore",
                ver("a_restore"),
                "workspace_a",
                false,
            ),
            &store,
        )?;
        f.state.lock().unwrap().next_write_fault =
            Some(WriteFault::MutateVersionBeforeCheck("a_restore".into()));
        assert!(f
            .client
            .restore_native_trash_member(&scope_a, TEST_ACCOUNT, stale_permit, &mut store)
            .is_err());
        let rec_412 = store.inspect_record(&op_hex(0x30))?.unwrap();
        assert_eq!(rec_412.state, NativeTrashCommitState::RejectedPrecondition);
        assert_eq!(rec_412.http_status, Some(412));
        // Re-using burned op_id 0x30 is strictly refused!
        assert!(f
            .client
            .issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x30,
                    ScopedNativeTrashOp::Restore,
                    "a_restore",
                    ver("a_restore"),
                    "workspace_a",
                    false,
                ),
                &store,
            )
            .is_err());

        // 5. Verified single-use restore succeeds with fresh permit & exact leaf ETag.
        let restore_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x40,
                ScopedNativeTrashOp::Restore,
                "a_restore",
                ver("a_restore"),
                "workspace_a",
                false,
            ),
            &store,
        )?;
        let restore_receipt = f.client.restore_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            restore_permit,
            &mut store,
        )?;
        assert_eq!(restore_receipt.object_id, "a_restore");
        assert_eq!(restore_receipt.root_id, "workspace_a");
        assert_eq!(restore_receipt.group_id, GROUP_A);
        assert_eq!(restore_receipt.name, "restore_me.txt");
        assert_eq!(
            restore_receipt.stored_bytes,
            Some(b"payload-a-restore".len() as u64)
        );
        assert_eq!(
            store.inspect_record(&op_hex(0x40))?.unwrap().state,
            NativeTrashCommitState::Committed
        );

        // 6. Old route switch: workspace switched new-item routing to MoveToOwnedTrash,
        //    but old item whose prior durable origin is Native still restores cleanly
        //    under its Native prior origin (and refuses Managed origin).
        let mut route_switch_bad = input_for(
            0x41,
            ScopedNativeTrashOp::Restore,
            "a_route_native",
            ver("a_route_native"),
            "workspace_a",
            false,
        );
        route_switch_bad.prior_origin = RecycledGroupOrigin::Managed;
        route_switch_bad.active_workspace_strategy = RecycleStrategy::MoveToOwnedTrash;
        assert!(f
            .client
            .issue_native_trash_authority_permit(&scope_a, &route_switch_bad, &store)
            .is_err());

        let mut route_switch_ok = input_for(
            0x42,
            ScopedNativeTrashOp::Restore,
            "a_route_native",
            ver("a_route_native"),
            "workspace_a",
            false,
        );
        route_switch_ok.prior_origin = RecycledGroupOrigin::Native;
        route_switch_ok.active_workspace_strategy = RecycleStrategy::MoveToOwnedTrash;
        let switched_permit = f
            .client
            .issue_native_trash_authority_permit(&scope_a, &route_switch_ok, &store)?;
        let switched_receipt = f.client.restore_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            switched_permit,
            &mut store,
        )?;
        assert_eq!(switched_receipt.object_id, "a_route_native");

        // 7. Empty trashed folder restores cleanly when pre/post subtree is complete & empty.
        let empty_dir_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x43,
                ScopedNativeTrashOp::Restore,
                "a_empty_dir",
                ver("a_empty_dir"),
                "workspace_a",
                false,
            ),
            &store,
        )?;
        let empty_dir_receipt = f.client.restore_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            empty_dir_permit,
            &mut store,
        )?;
        assert_eq!(empty_dir_receipt.object_id, "a_empty_dir");

        // 8. Verified permanent delete: direct leaf, inherited leaf, then now-empty folder.
        let purge_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x50,
                ScopedNativeTrashOp::PermanentDelete,
                "a_purge",
                ver("a_purge"),
                "workspace_a",
                true,
            ),
            &store,
        )?;
        let purge_receipt = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            purge_permit,
            &mut store,
        )?;
        assert_eq!(purge_receipt.object_id, "a_purge");
        assert_ne!(purge_receipt.absence_proof, [0; 32]);
        assert!(!f.state.lock().unwrap().files.contains_key("a_purge"));

        let child_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x51,
                ScopedNativeTrashOp::PermanentDelete,
                "a_inherited",
                ver("a_inherited"),
                "a_trashed_dir",
                true,
            ),
            &store,
        )?;
        let child_receipt = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            child_permit,
            &mut store,
        )?;
        assert_ne!(child_receipt.absence_proof, [0; 32]);

        let dir_permit = f.client.issue_native_trash_authority_permit(
            &scope_a,
            &input_for(
                0x52,
                ScopedNativeTrashOp::PermanentDelete,
                "a_trashed_dir",
                ver("a_trashed_dir"),
                "workspace_a",
                true,
            ),
            &store,
        )?;
        let dir_receipt = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            dir_permit,
            &mut store,
        )?;
        assert_ne!(dir_receipt.absence_proof, [0; 32]);

        // 9. Workspace B untouched, 0 unconditional writes, 0 emptyTrash hits.
        let d = f.state.lock().unwrap();
        assert_eq!(d.unconditional_writes, 0);
        assert_eq!(d.empty_trash_hits, 0);
        assert!(d
            .requests
            .iter()
            .all(|(_, p)| !p.to_ascii_lowercase().contains("emptytrash") && p != "/drive/v3/files/trash"));
        for (id, meta) in &b_snapshot_files {
            assert_eq!(d.files.get(id), Some(meta), "Workspace B metadata drifted for {id}");
        }
        for (id, bytes) in &b_snapshot_content {
            assert_eq!(d.content.get(id), Some(bytes), "Workspace B content drifted for {id}");
        }
        Ok(())
    }

    #[test]
    fn durable_unknown_commit_holds_across_restart_for_5xx_404_lost_receipt_and_drift() -> Result<()> {
        let f = ScopedFixture::new();
        {
            let mut d = f.state.lock().unwrap();
            d.insert_folder("workspace_a", TEST_ROOT, "WorkspaceA", None);
            d.insert_folder("workspace_b", TEST_ROOT, "WorkspaceB", None);
            d.insert_folder("sub_a", "workspace_a", "SubA", None);
            d.insert_file("item_503", "workspace_a", "f503.txt", b"503", None);
            d.insert_file("item_404", "workspace_a", "f404.txt", b"404", None);
            d.insert_file("item_lost", "workspace_a", "lost.txt", b"lost", None);
            d.insert_file("item_drift", "sub_a", "drift.txt", b"drift", None);
            d.insert_folder("dir_race", "workspace_a", "race_dir", None);
            d.insert_file("item_armed_crash", "workspace_a", "crash.txt", b"crash", None);
            for id in [
                "item_503",
                "item_404",
                "item_lost",
                "item_drift",
                "dir_race",
                "item_armed_crash",
            ] {
                d.mark_trashed(id, true);
            }
        }
        let scope_a = Scope {
            root_id: "workspace_a".into(),
            drive_id: None,
        };
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("unknown-commit-restart.db");
        let ver = |id: &str| f.state.lock().unwrap().version(id);

        {
            let mut store = NativeTrashUnknownCommitStore::open(&db_path)?;

            // 1. HTTP 503 on DELETE -> UnknownCommitHold
            let p503 = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x61,
                    ScopedNativeTrashOp::PermanentDelete,
                    "item_503",
                    ver("item_503"),
                    "workspace_a",
                    true,
                ),
                &store,
            )?;
            f.state.lock().unwrap().next_write_fault =
                Some(WriteFault::Status(StatusCode::SERVICE_UNAVAILABLE));
            assert!(f
                .client
                .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, p503, &mut store)
                .is_err());

            // 2. Bare HTTP 404 on DELETE -> NEVER accepted as proven deletion -> UnknownCommitHold
            let p404 = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x62,
                    ScopedNativeTrashOp::PermanentDelete,
                    "item_404",
                    ver("item_404"),
                    "workspace_a",
                    true,
                ),
                &store,
            )?;
            f.state.lock().unwrap().next_write_fault =
                Some(WriteFault::Status(StatusCode::NOT_FOUND));
            assert!(f
                .client
                .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, p404, &mut store)
                .is_err());

            // 3. Lost / malformed receipt on 200 OK PATCH -> UnknownCommitHold
            let plost = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x63,
                    ScopedNativeTrashOp::Restore,
                    "item_lost",
                    ver("item_lost"),
                    "workspace_a",
                    false,
                ),
                &store,
            )?;
            f.state.lock().unwrap().next_write_fault = Some(WriteFault::MalformedReceipt200);
            assert!(f
                .client
                .restore_native_trash_member(&scope_a, TEST_ACCOUNT, plost, &mut store)
                .is_err());

            // 4. Post-mutation ancestor drift on DELETE -> UnknownCommitHold
            let pdrift = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x64,
                    ScopedNativeTrashOp::PermanentDelete,
                    "item_drift",
                    ver("item_drift"),
                    "sub_a",
                    true,
                ),
                &store,
            )?;
            f.state.lock().unwrap().next_write_fault = Some(WriteFault::DriftParentOnSuccess {
                ancestor_id: "sub_a".into(),
                new_parent: "workspace_b".into(),
            });
            assert!(f
                .client
                .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, pdrift, &mut store)
                .is_err());

            // 5. Post-restore racing child inside empty folder -> UnknownCommitHold
            let prace = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x65,
                    ScopedNativeTrashOp::Restore,
                    "dir_race",
                    ver("dir_race"),
                    "workspace_a",
                    false,
                ),
                &store,
            )?;
            f.state.lock().unwrap().next_write_fault =
                Some(WriteFault::InjectRacingChildOnSuccess {
                    parent_id: "dir_race".into(),
                    child_id: "racing_child".into(),
                    child_name: "sneaky.txt".into(),
                });
            assert!(f
                .client
                .restore_native_trash_member(&scope_a, TEST_ACCOUNT, prace, &mut store)
                .is_err());

            // 6. Crash while Armed (before provider outcome recorded)
            let pcrash = f.client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x66,
                    ScopedNativeTrashOp::PermanentDelete,
                    "item_armed_crash",
                    ver("item_armed_crash"),
                    "workspace_a",
                    true,
                ),
                &store,
            )?;
            store.arm_before_mutation(&pcrash)?;
        }

        // Simulate process restart by reopening the SQLite durable store from disk.
        let reopened = NativeTrashUnknownCommitStore::open(&db_path)?;
        let holds = reopened.unresolved_holds_for_scope(TEST_ACCOUNT, None, "workspace_a")?;
        assert_eq!(holds.len(), 6);
        assert_eq!(
            reopened.inspect_record(&op_hex(0x61))?.unwrap().http_status,
            Some(503)
        );
        assert_eq!(
            reopened.inspect_record(&op_hex(0x62))?.unwrap().http_status,
            Some(404)
        );
        assert_eq!(
            reopened.inspect_record(&op_hex(0x63))?.unwrap().http_status,
            Some(200)
        );
        assert_eq!(
            reopened.inspect_record(&op_hex(0x66))?.unwrap().state,
            NativeTrashCommitState::Armed
        );
        assert!(reopened
            .inspect_record(&op_hex(0x66))?
            .unwrap()
            .state
            .is_unresolved_hold());

        // After restart, attempting ANY fresh op_id on held objects is refused with 0 writes!
        let writes_before_replay = f.state.lock().unwrap().writes;
        for (idx, (obj_id, op, confirm)) in [
            ("item_503", ScopedNativeTrashOp::PermanentDelete, true),
            ("item_404", ScopedNativeTrashOp::PermanentDelete, true),
            ("item_armed_crash", ScopedNativeTrashOp::PermanentDelete, true),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                f.client
                    .issue_native_trash_authority_permit(
                        &scope_a,
                        &input_for(
                            0x70 + idx as u8,
                            op,
                            obj_id,
                            ver(obj_id),
                            "workspace_a",
                            confirm,
                        ),
                        &reopened,
                    )
                    .is_err(),
                "held object {obj_id} must refuse blind replay after restart"
            );
        }
        let d = f.state.lock().unwrap();
        assert_eq!(d.writes, writes_before_replay);
        assert_eq!(d.unconditional_writes, 0);
        assert_eq!(d.empty_trash_hits, 0);
        Ok(())
    }

    #[test]
    fn transport_drop_during_mutation_persists_unknown_commit_hold_without_replay() -> Result<()> {
        // Minimal raw TCP server: serves valid GET metadata + ETag for preflight,
        // then abruptly closes the TCP socket on PATCH/DELETE to simulate a
        // mid-flight network drop / timeout with unknown server commit status.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let base = format!("http://{}", listener.local_addr()?);
        let write_attempts = Arc::new(Mutex::new(0usize));
        let write_attempts_srv = write_attempts.clone();
        let sha = hex::encode(Sha256::digest(b"drop"));
        let md5 = hex::encode(Md5::digest(b"drop"));

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                }
                if req_line.starts_with("DELETE ") || req_line.starts_with("PATCH ") {
                    *write_attempts_srv.lock().unwrap() += 1;
                    // Drop TCP stream without writing any HTTP status line.
                    drop(stream);
                    break;
                }
                let body = if req_line.contains("/drive/v3/about") {
                    json!({"user": {"permissionId": TEST_ACCOUNT}}).to_string()
                } else if req_line.contains("/drive/v3/files/workspace_a") {
                    json!({
                        "id": "workspace_a",
                        "name": "WorkspaceA",
                        "mimeType": super::super::FOLDER,
                        "version": "1",
                        "trashed": false,
                        "explicitlyTrashed": false,
                        "parents": [TEST_ROOT]
                    })
                    .to_string()
                } else {
                    json!({
                        "id": "drop_item",
                        "name": "drop.txt",
                        "mimeType": "application/octet-stream",
                        "version": "2",
                        "trashed": true,
                        "explicitlyTrashed": true,
                        "parents": ["workspace_a"],
                        "size": "4",
                        "sha256Checksum": sha,
                        "md5Checksum": md5
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let client = Client::for_test(&base);
        let scope_a = Scope {
            root_id: "workspace_a".into(),
            drive_id: None,
        };
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("drop-unknown-commit.db");
        {
            let mut store = NativeTrashUnknownCommitStore::open(&db_path)?;
            let permit = client.issue_native_trash_authority_permit(
                &scope_a,
                &input_for(
                    0x81,
                    ScopedNativeTrashOp::PermanentDelete,
                    "drop_item",
                    "2".into(),
                    "workspace_a",
                    true,
                ),
                &store,
            )?;
            assert!(client
                .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, permit, &mut store)
                .is_err());
        }
        handle.join().unwrap();
        assert_eq!(*write_attempts.lock().unwrap(), 1);

        // After restart, the transport drop is durably held as UnknownCommitHold
        // with http_status == None and blocks any replay.
        let reopened = NativeTrashUnknownCommitStore::open(&db_path)?;
        let rec = reopened.inspect_record(&op_hex(0x81))?.unwrap();
        assert_eq!(rec.state, NativeTrashCommitState::UnknownCommitHold);
        assert_eq!(rec.http_status, None);
        assert!(reopened.has_unresolved_hold_for_object(
            TEST_ACCOUNT,
            None,
            "workspace_a",
            "drop_item"
        )?);
        assert!(reopened
            .ensure_not_blocked(&op_hex(0x82), TEST_ACCOUNT, None, "workspace_a", "drop_item")
            .is_err());
        Ok(())
    }
}
