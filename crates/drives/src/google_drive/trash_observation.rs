//! Exact selected native-trash member observation and workspace-scoped native
//! recycle primitives. Never enumerate account-wide trash, never call
//! account-wide `emptyTrash`, and never infer logical membership from a name.
use super::{
    http::{json, Client, RetryPolicy},
    listing::{escape_query_literal, validate_metadata, FIELDS},
    valid_id, Item, Scope,
};
use anyhow::{bail, ensure, Context, Result};
use cloudsync_base::remote_recycle::{
    NativeDeletionObservation, NativeTrashPathSegment, RecycledGroupOrigin,
    UnqualifiedNativeTrashMember,
};
use reqwest::{header::ETAG, Method};
#[cfg(test)]
use reqwest::header::IF_MATCH;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use std::collections::{BTreeSet, HashSet, VecDeque};

const MAX_ANCESTORS: usize = 128;
const MAX_LIST_PAGES: usize = 1024;
const MAX_SCOPED_TRASH_ITEMS: usize = 4096;

#[derive(Deserialize)]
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

/// Single-shot operation tracker preventing duplicate/replayed native trash
/// mutations within an owner session.
#[derive(Clone, Debug, Default)]
pub struct NativeTrashOpGuard {
    executed: BTreeSet<String>,
}

impl NativeTrashOpGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, op_id: &str) -> bool {
        self.executed.contains(op_id)
    }

    pub fn arm_once(&mut self, op_id: &str) -> Result<()> {
        ensure!(valid_op_id(op_id), "invalid native trash operation ID");
        ensure!(
            self.executed.insert(op_id.to_owned()),
            "duplicate native trash operation ID refused"
        );
        Ok(())
    }
}

/// Exact preconditions for a single workspace-scoped Google Drive native trash
/// restore or permanent deletion. Every field is checked before any write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedNativeTrashMutation {
    pub op_id: String,
    pub origin: RecycledGroupOrigin,
    pub expected_root_id: String,
    pub expected_drive_id: Option<String>,
    pub object_id: String,
    pub object_version: String,
    pub parent_id: String,
    pub confirm_irreversible: bool,
}

impl ScopedNativeTrashMutation {
    fn validate(&self, scope: &Scope, require_irreversible: bool) -> Result<()> {
        ensure!(valid_op_id(&self.op_id), "invalid native trash operation ID");
        ensure!(
            self.origin == RecycledGroupOrigin::Native,
            "stale or non-native recycle origin refused for Google Drive native trash mutation"
        );
        ensure!(
            self.expected_root_id == scope.root_id && self.expected_drive_id == scope.drive_id,
            "Google Drive native trash scope drift refused"
        );
        ensure!(
            valid_id(&self.object_id)
                && self.object_id != "root"
                && self.object_id != "trash"
                && self.object_id != scope.root_id
                && valid_id(&self.parent_id)
                && !self.object_version.is_empty(),
            "invalid Google Drive native trash target identity"
        );
        forbid_account_wide_empty_trash(&self.object_id)?;
        if require_irreversible {
            ensure!(
                self.confirm_irreversible,
                "irreversible confirmation required for Google Drive permanent delete"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTrashRestoreReceipt {
    pub op_id: String,
    pub root_id: String,
    pub drive_id: Option<String>,
    pub object_id: String,
    pub previous_version: String,
    pub new_version: String,
    pub parent_id: String,
    pub name: String,
    pub stored_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTrashPermanentDeleteReceipt {
    pub op_id: String,
    pub root_id: String,
    pub drive_id: Option<String>,
    pub object_id: String,
    pub deleted_version: String,
    pub parent_id: String,
    pub absence_proof: [u8; 32],
}

fn parse_strong_etag(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|tag| {
            tag.len() >= 2
                && tag.len() <= 512
                && tag.starts_with('"')
                && tag.ends_with('"')
                && tag.bytes().all(|b| b.is_ascii_graphic())
                && !tag[1..tag.len() - 1].contains('"')
        })
        .map(str::to_owned)
}

impl Client {
    fn native_trash_metadata_with_etag(&self, id: &str) -> Result<(NativeTrashItem, Option<String>)> {
        ensure!(
            valid_id(id) && id != "root" && id != "trash",
            "exact native trash object ID required"
        );
        let route = format!("/drive/v3/files/{id}");
        forbid_account_wide_empty_trash(&route)?;
        let fields = format!("{FIELDS},explicitlyTrashed");
        let response =
            self.get_with_refresh(&route, &[("supportsAllDrives", "true"), ("fields", fields.as_str())])?;
        let etag = parse_strong_etag(response.headers());
        let observed: NativeTrashItem = json(response)?;
        validate_metadata(&observed.item)?;
        ensure!(observed.item.id == id, "native trash object ID changed");
        Ok((observed, etag))
    }

    fn native_trash_metadata(&self, id: &str) -> Result<NativeTrashItem> {
        Ok(self.native_trash_metadata_with_etag(id)?.0)
    }

    fn observe_native_trash_member_with_etag(
        &self,
        scope: &Scope,
        account: &str,
        object_id: &str,
        object_version: &str,
        parent_id: &str,
    ) -> Result<(UnqualifiedNativeTrashMember, NativeTrashItem, Option<String>)> {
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
        let mut leaf_etag = None;
        for _ in 0..MAX_ANCESTORS {
            ensure!(seen.insert(id.clone()), "cyclic native trash ancestry");
            let (observed, etag) = self.native_trash_metadata_with_etag(&id)?;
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
                leaf_etag = etag;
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
        for saved in chain.iter().rev() {
            ensure!(
                self.native_trash_metadata(&saved.item.id)?.same(saved),
                "native trash ancestry changed during readback"
            );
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
        let leaf_item = NativeTrashItem {
            item: chain[0].item.clone(),
            explicitly_trashed: chain[0].explicitly_trashed,
        };
        let chain = chain
            .into_iter()
            .rev()
            .map(|saved| {
                let directory = saved.item.folder();
                NativeTrashPathSegment {
                    object_id: saved.item.id,
                    object_version: saved.item.version,
                    display_name: saved.item.name,
                    directory,
                    deleted_or_trashed: saved.item.trashed,
                    explicitly_trashed: Some(saved.explicitly_trashed),
                }
            })
            .collect();
        let observed = UnqualifiedNativeTrashMember {
            root_id: scope.root_id.clone(),
            chain,
            stored_bytes,
            first_explicit_trash_id: Some(
                first_explicit.context("native trash direct ancestor unavailable")?,
            ),
            observation: NativeDeletionObservation::ProviderTrash,
        };
        Ok((observed, leaf_item, leaf_etag))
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
            .observe_native_trash_member_with_etag(scope, account, object_id, object_version, parent_id)?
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
    /// reverse readback verification.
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
    fn verify_live_ancestry_reverse(
        &self,
        scope: &Scope,
        account: &str,
        object_id: &str,
        expected_version: &str,
        expected_parent: &str,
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

    /// Workspace-scoped single-member native restore (`PATCH /drive/v3/files/{id}`
    /// with `{"trashed": false}`). Strictly gated by authenticated account,
    /// exact `drive_id` + `root_id`, exact `object_id` + `object_version`,
    /// direct parent chain + reverse readback, live no-clobber check, single-shot
    /// `op_guard`, and post-restore reverse readback.
    // Synthetic protocol actor only. Not production-authorized by optional
    // If-Match or a read-only owner token.
    #[cfg(test)]
    pub(super) fn restore_native_trash_member(
        &self,
        scope: &Scope,
        account: &str,
        req: &ScopedNativeTrashMutation,
        op_guard: &mut NativeTrashOpGuard,
    ) -> Result<NativeTrashRestoreReceipt> {
        req.validate(scope, false)?;
        ensure!(
            !op_guard.contains(&req.op_id),
            "duplicate native trash restore operation refused"
        );
        let (observed, leaf, etag) = self.observe_native_trash_member_with_etag(
            scope,
            account,
            &req.object_id,
            &req.object_version,
            &req.parent_id,
        )?;
        // Inherited trashed children cannot be cleanly restored while an ancestor
        // folder remains trashed; require direct explicit trash with live parent.
        ensure!(
            observed.first_explicit_trash_id.as_deref() == Some(req.object_id.as_str())
                && observed
                    .chain
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|parent| parent.object_id == req.parent_id && !parent.deleted_or_trashed),
            "cannot restore inherited trashed child before its explicitly trashed ancestor"
        );
        // No-clobber guard: refuse if an active sibling with the same name exists.
        let target_folded = leaf.item.name.to_lowercase();
        let active_siblings = self.children(scope, &req.parent_id)?;
        ensure!(
            !active_siblings
                .iter()
                .any(|s| s.name.to_lowercase() == target_folded || s.id == req.object_id),
            "restore target name or ID is already occupied in live parent"
        );
        op_guard.arm_once(&req.op_id)?;
        let route = format!("/drive/v3/files/{}", req.object_id);
        forbid_account_wide_empty_trash(&route)?;
        let fields = format!("{FIELDS},explicitlyTrashed");
        let body = json!({"trashed": false});
        let response = self.send_with_retry(RetryPolicy::Write, || {
            let mut request = self.request(Method::PATCH, &route)?.query(&[
                ("supportsAllDrives", "true"),
                ("fields", fields.as_str()),
            ]);
            if let Some(tag) = etag.as_deref() {
                request = request.header(IF_MATCH, tag);
            }
            Ok(request.json(&body))
        })?;
        let restored: NativeTrashItem = json(response)?;
        validate_metadata(&restored.item)?;
        ensure!(
            restored.item.id == req.object_id
                && restored.item.drive_id == scope.drive_id
                && restored.item.parents.as_slice() == [req.parent_id.as_str()]
                && restored.item.name == leaf.item.name
                && !restored.item.trashed
                && !restored.explicitly_trashed
                && restored.item.same_content(&leaf.item)
                && restored.item.version.parse::<u64>()? > leaf.item.version.parse::<u64>()?,
            "Google Drive restore response failed identity, revision or content verification"
        );
        self.verify_live_ancestry_reverse(
            scope,
            account,
            &restored.item.id,
            &restored.item.version,
            &req.parent_id,
        )?;
        let stored_bytes = restored
            .item
            .size
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()?;
        Ok(NativeTrashRestoreReceipt {
            op_id: req.op_id.clone(),
            root_id: scope.root_id.clone(),
            drive_id: scope.drive_id.clone(),
            object_id: restored.item.id,
            previous_version: leaf.item.version,
            new_version: restored.item.version,
            parent_id: req.parent_id.clone(),
            name: restored.item.name,
            stored_bytes,
        })
    }

    /// Workspace-scoped single-member permanent deletion (`DELETE /drive/v3/files/{id}`).
    /// Strictly gated by irreversible confirmation, authenticated account, exact
    /// `drive_id` + `root_id`, exact `object_id` + `object_version`, verified
    /// direct/inherited ancestor chain + reverse readback, single-shot `op_guard`,
    /// and mandatory HTTP 404 absence readback. NEVER calls `emptyTrash`.
    #[cfg(test)]
    pub(super) fn permanently_delete_native_trash_member(
        &self,
        scope: &Scope,
        account: &str,
        req: &ScopedNativeTrashMutation,
        op_guard: &mut NativeTrashOpGuard,
    ) -> Result<NativeTrashPermanentDeleteReceipt> {
        req.validate(scope, true)?;
        ensure!(
            !op_guard.contains(&req.op_id),
            "duplicate native trash permanent delete operation refused"
        );
        let root_before = self.native_trash_metadata(&scope.root_id)?;
        let (_observed, leaf, etag) = self.observe_native_trash_member_with_etag(
            scope,
            account,
            &req.object_id,
            &req.object_version,
            &req.parent_id,
        )?;
        if leaf.item.folder() {
            ensure!(
                self.direct_trashed_children(scope, &req.object_id)?.is_empty()
                    && self.children(scope, &req.object_id)?.is_empty(),
                "refusing recursive permanent delete of non-empty Google Drive trashed folder"
            );
        }
        let route = format!("/drive/v3/files/{}", req.object_id);
        forbid_account_wide_empty_trash(&route)?;
        op_guard.arm_once(&req.op_id)?;
        let _response = self.send_with_retry(RetryPolicy::Write, || {
            let mut request = self
                .request(Method::DELETE, &route)?
                .query(&[("supportsAllDrives", "true")]);
            if let Some(tag) = etag.as_deref() {
                request = request.header(IF_MATCH, tag);
            }
            Ok(request)
        })?;
        ensure!(
            !self.exists_id(&req.object_id)?,
            "Google Drive permanent delete absence readback failed"
        );
        let root_after = self.native_trash_metadata(&scope.root_id)?;
        ensure!(
            root_after.same(&root_before) && self.account_id()? == account,
            "selected root or account drifted after permanent delete"
        );
        let proof_bytes = serde_json::to_vec(&(
            "CS/google-drive-native-permanent-delete-v1",
            account,
            &scope.root_id,
            &scope.drive_id,
            &req.op_id,
            &req.object_id,
            &req.object_version,
            &req.parent_id,
        ))?;
        let absence_proof = *blake3::hash(&proof_bytes).as_bytes();
        Ok(NativeTrashPermanentDeleteReceipt {
            op_id: req.op_id.clone(),
            root_id: scope.root_id.clone(),
            drive_id: scope.drive_id.clone(),
            object_id: req.object_id.clone(),
            deleted_version: req.object_version.clone(),
            parent_id: req.parent_id.clone(),
            absence_proof,
        })
    }
}

#[cfg(test)]
mod scoped_native_recycle_tests {
    use super::*;
    use axum::{
        body::Bytes,
        extract::{Query, State},
        http::{HeaderMap, Method, StatusCode, Uri},
        response::{IntoResponse, Response},
        Json, Router,
    };
    use protocol_digest::{Digest, Md5, Sha256};
    use serde_json::Value;
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    const TEST_ROOT: &str = "my_drive_root";
    const TEST_ACCOUNT: &str = "acct-same-user-01";

    #[derive(Default)]
    struct MockDrive {
        account: String,
        files: BTreeMap<String, Value>,
        content: BTreeMap<String, Vec<u8>>,
        writes: usize,
        deletes: usize,
        empty_trash_hits: usize,
        requests: Vec<(Method, String)>,
        drift_on_nth_get: Option<(String, usize)>,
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
                        "incompleteSearch": false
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
                let etag = format!("\"{}\"", file["version"].as_str().unwrap());
                ([("etag", etag)], Json(file)).into_response()
            }
            Method::PATCH => {
                let Some(existing) = d.files.get(id).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let expected_etag = format!("\"{}\"", existing["version"].as_str().unwrap());
                if let Some(if_match) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                    if if_match != expected_etag {
                        return StatusCode::PRECONDITION_FAILED.into_response();
                    }
                }
                let patch: Value = serde_json::from_slice(&body).unwrap();
                d.writes += 1;
                let updated = d.bump(id);
                if let Some(trashed) = patch.get("trashed").and_then(Value::as_bool) {
                    updated["trashed"] = json!(trashed);
                    updated["explicitlyTrashed"] = json!(trashed);
                }
                let out = updated.clone();
                let etag = format!("\"{}\"", out["version"].as_str().unwrap());
                ([("etag", etag)], Json(out)).into_response()
            }
            Method::DELETE => {
                let Some(existing) = d.files.get(id).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let expected_etag = format!("\"{}\"", existing["version"].as_str().unwrap());
                if let Some(if_match) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                    if if_match != expected_etag {
                        return StatusCode::PRECONDITION_FAILED.into_response();
                    }
                }
                d.writes += 1;
                d.deletes += 1;
                d.files.remove(id);
                d.content.remove(id);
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

    #[test]
    fn exposed_native_mutation_wrappers_hold_before_any_provider_or_owner_io()->Result<()> {
        // The actual provider mock is listening; neither raw positive input
        // nor a fresh process-local guard can authorize a production write.
        struct ForbiddenOwnerRead;
        impl cloudsync_base::processor_family::sealed::VerifiedWorkspaceFamilySealed for ForbiddenOwnerRead{}
        impl cloudsync_base::processor_family::VerifiedWorkspaceFamily for ForbiddenOwnerRead{
            fn require_cloudsync(&self)->Result<()>{panic!("unqualified write entered owner qualification")}
            fn verify_workspace(&self,_:&cloudsync_base::model::Workspace,_:&cloudsync_base::storage_config::Config)->Result<()>{panic!("unqualified write entered owner qualification")}
            fn verify_workspace_readonly(&self,_:&cloudsync_base::model::Workspace,_:&cloudsync_base::storage_config::Config)->Result<()>{panic!("unqualified write entered owner qualification")}
            fn was_fresh_enrollment(&self)->bool{panic!("unqualified write entered owner qualification")}
        }
        let f=ScopedFixture::new();
        {
            let mut d=f.state.lock().unwrap();
            d.insert_folder("workspace_a",TEST_ROOT,"Workspace A",None);
            d.insert_file("old","workspace_a","same.txt",b"old bytes",None);
            d.mark_trashed("old",true);
        }
        let scope=Scope{root_id:"workspace_a".into(),drive_id:None};
        let dir=tempfile::tempdir()?;let root=dir.path().join("root");std::fs::create_dir(&root)?;
        let workspace=cloudsync_base::model::Workspace::open(&root,&dir.path().join("state"))?;
        let config:cloudsync_base::storage_config::Config=serde_json::from_value(json!({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"workspace_a"}}))?;
        let owner=super::super::OwnerObservation{workspace:&workspace,scope:&scope,account:TEST_ACCOUNT,client:&f.client};
        let mut guard=NativeTrashOpGuard::new();
        let req=ScopedNativeTrashMutation{op_id:op_hex(91),origin:RecycledGroupOrigin::Native,expected_root_id:scope.root_id.clone(),expected_drive_id:None,
            object_id:"old".into(),object_version:f.state.lock().unwrap().version("old"),parent_id:"workspace_a".into(),confirm_irreversible:true};
        let (before_files,before_content,before_requests)={let d=f.state.lock().unwrap();(d.files.clone(),d.content.clone(),d.requests.len())};
        assert!(owner.restore_native_trash_member(&ForbiddenOwnerRead,&config,&req,&mut guard).is_err());
        assert!(owner.permanently_delete_native_trash_member(&ForbiddenOwnerRead,&config,&req,&mut guard).is_err());
        assert!(!guard.contains(&req.op_id));
        let d=f.state.lock().unwrap();
        assert_eq!(d.requests.len(),before_requests);assert_eq!(d.writes,0);assert_eq!(d.deletes,0);assert_eq!(d.empty_trash_hits,0);
        assert_eq!(d.files,before_files);assert_eq!(d.content,before_content);
        Ok(())
    }

    /// Isolated loopback HTTP/protocol fixture for same-account Workspace A vs
    /// Workspace B. This proves protocol-level gating and isolation on a local
    /// mock server; real Google Drive account qualification remains separate.
    #[test]
    fn workspace_a_and_b_same_account_scoped_native_recycle_restore_and_permanent_delete() -> Result<()> {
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
            d.insert_file("a_collide_live", "workspace_a", "busy.txt", b"live-occupant", None);
            d.insert_file("a_collide_trash", "workspace_a", "busy.txt", b"trashed-old", None);
            d.mark_trashed("a_restore", true);
            d.mark_trashed("a_purge", true);
            d.mark_trashed("a_trashed_dir", true);
            d.mark_trashed("a_inherited", false);
            d.mark_trashed("a_collide_trash", true);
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
        let mut guard = NativeTrashOpGuard::new();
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
                "a_collide_trash".into(),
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
            assert!(parse_scoped_native_trash_op(bad_op).is_err(), "expected reject for {bad_op}");
        }
        assert_eq!(
            parse_scoped_native_trash_op("observe_selected_scope")?,
            ScopedNativeTrashOp::ObserveSelectedScope
        );
        assert_eq!(parse_scoped_native_trash_op("restore")?, ScopedNativeTrashOp::Restore);
        assert_eq!(
            parse_scoped_native_trash_op("permanent_delete")?,
            ScopedNativeTrashOp::PermanentDelete
        );

        // 3. Negative gates before any write: stale origin, foreign ID, wrong version,
        //    scope drift, missing irreversible confirmation, active collision, inherited child.
        let writes_before_neg = f.state.lock().unwrap().writes;
        // Stale / wrong origin (Managed)
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(1),
                    origin: RecycledGroupOrigin::Managed,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_restore".into(),
                    object_version: ver("a_restore"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Foreign Workspace B ID under Workspace A scope
        assert!(f
            .client
            .permanently_delete_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(2),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "b_trash".into(),
                    object_version: ver("b_trash"),
                    parent_id: "workspace_b".into(),
                    confirm_irreversible: true,
                },
                &mut guard,
            )
            .is_err());
        // Wrong version
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(3),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_restore".into(),
                    object_version: "999".into(),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Scope drift (wrong expected_root_id and wrong expected_drive_id)
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(4),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_b".into(),
                    expected_drive_id: None,
                    object_id: "a_restore".into(),
                    object_version: ver("a_restore"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        assert!(f
            .client
            .permanently_delete_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(5),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: Some("shared-drive-9".into()),
                    object_id: "a_purge".into(),
                    object_version: ver("a_purge"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: true,
                },
                &mut guard,
            )
            .is_err());
        // Wrong authenticated account
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                "other-account-99",
                &ScopedNativeTrashMutation {
                    op_id: op_hex(6),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_restore".into(),
                    object_version: ver("a_restore"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Missing irreversible confirmation on permanent delete
        assert!(f
            .client
            .permanently_delete_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(7),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_purge".into(),
                    object_version: ver("a_purge"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Active name collision refuses restore (no-clobber)
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(8),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_collide_trash".into(),
                    object_version: ver("a_collide_trash"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Inherited child cannot restore before explicitly trashed parent folder
        assert!(f
            .client
            .restore_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(9),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_inherited".into(),
                    object_version: ver("a_inherited"),
                    parent_id: "a_trashed_dir".into(),
                    confirm_irreversible: false,
                },
                &mut guard,
            )
            .is_err());
        // Non-empty trashed folder refuses recursive permanent delete
        assert!(f
            .client
            .permanently_delete_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(10),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_trashed_dir".into(),
                    object_version: ver("a_trashed_dir"),
                    parent_id: "workspace_a".into(),
                    confirm_irreversible: true,
                },
                &mut guard,
            )
            .is_err());
        // Reverse readback drift during preflight refuses before any write
        f.state.lock().unwrap().drift_on_nth_get = Some(("a_trashed_dir".into(), 2));
        assert!(f
            .client
            .permanently_delete_native_trash_member(
                &scope_a,
                TEST_ACCOUNT,
                &ScopedNativeTrashMutation {
                    op_id: op_hex(11),
                    origin: RecycledGroupOrigin::Native,
                    expected_root_id: "workspace_a".into(),
                    expected_drive_id: None,
                    object_id: "a_inherited".into(),
                    object_version: ver("a_inherited"),
                    parent_id: "a_trashed_dir".into(),
                    confirm_irreversible: true,
                },
                &mut guard,
            )
            .is_err());
        assert_eq!(f.state.lock().unwrap().writes, writes_before_neg);
        // Move a_trashed_dir back under workspace_a after the drift test
        {
            let mut d = f.state.lock().unwrap();
            d.files.get_mut("a_trashed_dir").unwrap()["parents"] = json!(["workspace_a"]);
        }

        // 4. Workspace A exact authenticated restore succeeds.
        let restore_req = ScopedNativeTrashMutation {
            op_id: op_hex(0x10),
            origin: RecycledGroupOrigin::Native,
            expected_root_id: "workspace_a".into(),
            expected_drive_id: None,
            object_id: "a_restore".into(),
            object_version: ver("a_restore"),
            parent_id: "workspace_a".into(),
            confirm_irreversible: false,
        };
        let restore_receipt =
            f.client
                .restore_native_trash_member(&scope_a, TEST_ACCOUNT, &restore_req, &mut guard)?;
        assert_eq!(restore_receipt.object_id, "a_restore");
        assert_eq!(restore_receipt.root_id, "workspace_a");
        assert_eq!(restore_receipt.name, "restore_me.txt");
        assert_eq!(restore_receipt.stored_bytes, Some(b"payload-a-restore".len() as u64));
        assert_eq!(f.state.lock().unwrap().files["a_restore"]["trashed"], json!(false));

        // Duplicate op_id is strictly rejected (0 extra writes).
        let writes_after_restore = f.state.lock().unwrap().writes;
        assert!(f
            .client
            .restore_native_trash_member(&scope_a, TEST_ACCOUNT, &restore_req, &mut guard)
            .is_err());
        assert_eq!(f.state.lock().unwrap().writes, writes_after_restore);

        // 5. Workspace A exact authenticated permanent delete succeeds (direct leaf + inherited leaf + now-empty folder).
        let purge_req = ScopedNativeTrashMutation {
            op_id: op_hex(0x11),
            origin: RecycledGroupOrigin::Native,
            expected_root_id: "workspace_a".into(),
            expected_drive_id: None,
            object_id: "a_purge".into(),
            object_version: ver("a_purge"),
            parent_id: "workspace_a".into(),
            confirm_irreversible: true,
        };
        let purge_receipt = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            &purge_req,
            &mut guard,
        )?;
        assert_eq!(purge_receipt.object_id, "a_purge");
        assert_ne!(purge_receipt.absence_proof, [0; 32]);
        assert!(!f.state.lock().unwrap().files.contains_key("a_purge"));

        // Duplicate op_id on permanent delete is strictly rejected.
        let deletes_after_purge = f.state.lock().unwrap().deletes;
        assert!(f
            .client
            .permanently_delete_native_trash_member(&scope_a, TEST_ACCOUNT, &purge_req, &mut guard)
            .is_err());
        assert_eq!(f.state.lock().unwrap().deletes, deletes_after_purge);

        // Delete inherited child first, then its now-empty trashed parent folder.
        let child_purge = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            &ScopedNativeTrashMutation {
                op_id: op_hex(0x12),
                origin: RecycledGroupOrigin::Native,
                expected_root_id: "workspace_a".into(),
                expected_drive_id: None,
                object_id: "a_inherited".into(),
                object_version: ver("a_inherited"),
                parent_id: "a_trashed_dir".into(),
                confirm_irreversible: true,
            },
            &mut guard,
        )?;
        assert_ne!(child_purge.absence_proof, [0; 32]);
        let dir_purge = f.client.permanently_delete_native_trash_member(
            &scope_a,
            TEST_ACCOUNT,
            &ScopedNativeTrashMutation {
                op_id: op_hex(0x13),
                origin: RecycledGroupOrigin::Native,
                expected_root_id: "workspace_a".into(),
                expected_drive_id: None,
                object_id: "a_trashed_dir".into(),
                object_version: ver("a_trashed_dir"),
                parent_id: "workspace_a".into(),
                confirm_irreversible: true,
            },
            &mut guard,
        )?;
        assert_ne!(dir_purge.absence_proof, [0; 32]);

        // 6. Workspace B items remain 100% untouched & emptyTrash was NEVER called.
        let d = f.state.lock().unwrap();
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
}
