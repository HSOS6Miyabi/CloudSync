//! Typed decision batches (missing & conflict) and idempotent command inbox.
//!
//! Directly reuses `cloudsync_base::sync_decision::{Choice, Item}` so conflict
//! timestamp tie-breaking matches the desktop/CLI engine verbatim: equal
//! whole-second timestamps or unknown timestamps ALWAYS resolve `keep_latest`
//! to `keep_both`.

use cloudsync_base::sync_decision::{Choice, Item as SyncDecisionItem};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Missing,
    Conflicts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingResolutionChoice {
    SyncDelete,
    Restore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionChoice {
    ViewDetails,
    KeepBoth,
    KeepLatest,
    KeepRemote,
    KeepLocal,
}

impl ConflictResolutionChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ViewDetails => "view_details",
            Self::KeepBoth => "keep_both",
            Self::KeepLatest => "keep_latest",
            Self::KeepRemote => "keep_remote",
            Self::KeepLocal => "keep_local",
        }
    }

    pub fn to_decision_choice(self) -> Option<Choice> {
        match self {
            Self::ViewDetails => None,
            Self::KeepBoth => Some(Choice::Both),
            Self::KeepLatest => Some(Choice::Latest),
            Self::KeepRemote => Some(Choice::Remote),
            Self::KeepLocal => Some(Choice::Local),
        }
    }
}

fn choice_label(choice: Choice) -> &'static str {
    match choice {
        Choice::Both => "keep_both",
        Choice::Latest => "keep_latest",
        Choice::Remote => "keep_remote",
        Choice::Local => "keep_local",
    }
}

/// Compute `keep_latest` outcome directly via `cloudsync_base::sync_decision::Item::decide`.
pub fn preview_latest_conflict(
    identity: &str,
    local_mtime: u64,
    remote_mtime: i64,
    local_size: u64,
    remote_size: u64,
) -> String {
    match SyncDecisionItem::capture(&identity, local_mtime, remote_mtime, local_size, remote_size) {
        Ok(item) => choice_label(item.decide(Choice::Latest)).to_owned(),
        Err(_) => "keep_both".to_owned(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionItemView {
    pub item_id: String,
    pub path: String,
    pub is_dir: bool,
    #[serde(default)]
    pub children: usize,
    pub size: u64,
    pub mtime: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_mtime: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_mtime: Option<i64>,
    pub can_delete: bool,
    pub can_restore: bool,
    pub can_keep_local: bool,
    pub protected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_preview: Option<String>,
    pub resolved: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionBatch {
    pub batch_id: String,
    pub kind: DecisionKind,
    pub generation: String,
    pub revision: u64,
    pub items: Vec<DecisionItemView>,
    pub executable_delete_count: usize,
    pub executable_restore_count: usize,
    pub allowed_choices: Vec<String>,
    pub latest_preview: BTreeMap<String, String>,
    pub created_at: u64,
    pub resolved: bool,
}

impl DecisionBatch {
    pub fn new_missing(
        batch_id: impl Into<String>,
        generation: impl Into<String>,
        revision: u64,
        mut items: Vec<DecisionItemView>,
        workspace_can_delete: bool,
    ) -> Self {
        for item in &mut items {
            item.can_delete = workspace_can_delete && !item.protected;
            item.can_restore = true;
            item.latest_preview = None;
        }
        let mut batch = Self {
            batch_id: batch_id.into(),
            kind: DecisionKind::Missing,
            generation: generation.into(),
            revision,
            items,
            executable_delete_count: 0,
            executable_restore_count: 0,
            allowed_choices: if workspace_can_delete {
                vec!["sync_delete".into(), "restore".into()]
            } else {
                vec!["restore".into()]
            },
            latest_preview: BTreeMap::new(),
            created_at: super::workspace::now_unix_secs(),
            resolved: false,
        };
        batch.recompute_counts();
        batch
    }

    pub fn new_conflicts(
        batch_id: impl Into<String>,
        generation: impl Into<String>,
        revision: u64,
        mut items: Vec<DecisionItemView>,
    ) -> Self {
        let mut latest_preview = BTreeMap::new();
        for item in &mut items {
            let local_time = item.local_mtime.unwrap_or(item.mtime);
            let remote_time = item.remote_mtime.unwrap_or(0);
            let local_size = item.local_size.unwrap_or(item.size);
            let remote_size = item.remote_size.unwrap_or(item.size);
            let preview = preview_latest_conflict(
                &item.item_id,
                local_time,
                remote_time,
                local_size,
                remote_size,
            );
            item.latest_preview = Some(preview.clone());
            latest_preview.insert(item.item_id.clone(), preview);
            item.can_delete = false;
            item.can_restore = false;
        }
        let mut batch = Self {
            batch_id: batch_id.into(),
            kind: DecisionKind::Conflicts,
            generation: generation.into(),
            revision,
            items,
            executable_delete_count: 0,
            executable_restore_count: 0,
            allowed_choices: vec![
                "view_details".into(),
                "keep_both".into(),
                "keep_latest".into(),
                "keep_remote".into(),
                "keep_local".into(),
            ],
            latest_preview,
            created_at: super::workspace::now_unix_secs(),
            resolved: false,
        };
        batch.recompute_counts();
        batch
    }

    pub fn recompute_counts(&mut self) {
        let unresolved = self.items.iter().filter(|i| !i.resolved);
        if self.kind == DecisionKind::Missing {
            self.executable_delete_count = self
                .items
                .iter()
                .filter(|i| !i.resolved && !i.protected && i.can_delete)
                .count();
            self.executable_restore_count = self
                .items
                .iter()
                .filter(|i| !i.resolved && i.can_restore)
                .count();
            self.resolved = self.items.iter().all(|i| i.resolved);
        } else {
            self.executable_delete_count = 0;
            self.executable_restore_count = 0;
            self.resolved = unresolved.count() == 0;
        }
    }

    pub fn unresolved_count(&self) -> usize {
        self.items.iter().filter(|i| !i.resolved).count()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionBatchSummary {
    pub batch_id: String,
    pub kind: DecisionKind,
    pub generation: String,
    pub revision: u64,
    pub total_items: usize,
    pub unresolved_items: usize,
    pub executable_delete_count: usize,
    pub executable_restore_count: usize,
    pub allowed_choices: Vec<String>,
    pub resolved: bool,
}

impl From<&DecisionBatch> for DecisionBatchSummary {
    fn from(b: &DecisionBatch) -> Self {
        Self {
            batch_id: b.batch_id.clone(),
            kind: b.kind,
            generation: b.generation.clone(),
            revision: b.revision,
            total_items: b.items.len(),
            unresolved_items: b.unresolved_count(),
            executable_delete_count: b.executable_delete_count,
            executable_restore_count: b.executable_restore_count,
            allowed_choices: b.allowed_choices.clone(),
            resolved: b.resolved,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandAction {
    Pause,
    Resume,
    SyncNow,
    VerifyUpload {
        #[serde(default)]
        item_ids: Option<Vec<String>>,
    },
    Retry {
        #[serde(default)]
        item_ids: Option<Vec<String>>,
    },
    Cancel {
        #[serde(default)]
        transfer_id: Option<String>,
    },
    ResolveMissing {
        batch_id: String,
        expected_revision: u64,
        item_ids: Vec<String>,
        choice: MissingResolutionChoice,
    },
    ResolveConflicts {
        batch_id: String,
        expected_revision: u64,
        item_ids: Vec<String>,
        choice: ConflictResolutionChoice,
    },
}

impl CommandAction {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::SyncNow => "sync_now",
            Self::VerifyUpload { .. } => "verify_upload",
            Self::Retry { .. } => "retry",
            Self::Cancel { .. } => "cancel",
            Self::ResolveMissing { .. } => "resolve_missing",
            Self::ResolveConflicts { .. } => "resolve_conflicts",
        }
    }

    pub fn is_write_action(&self) -> bool {
        !matches!(
            self,
            Self::Pause
                | Self::Cancel { .. }
                | Self::ResolveConflicts {
                    choice: ConflictResolutionChoice::ViewDetails,
                    ..
                }
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandRequest {
    pub request_id: String,
    pub generation: String,
    #[serde(flatten)]
    pub action: CommandAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Accepted,
    Running,
    Completed,
    Partial,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandItemResult {
    pub item_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandRecord {
    pub command_id: String,
    pub request_id: String,
    pub workspace_id: String,
    pub generation: String,
    pub kind: String,
    pub status: CommandStatus,
    pub results: Vec<CommandItemResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandAcceptedResponse {
    pub command_id: String,
    pub request_id: String,
    pub status: CommandStatus,
    pub replayed: bool,
}

/// Apply a missing-item resolution decision to a frozen batch.
/// Protected items are NEVER deleted; they return a structured `skipped`
/// result while remaining unprotected selected items are processed.
pub fn apply_missing_resolution(
    batch: &mut DecisionBatch,
    item_ids: &[String],
    choice: MissingResolutionChoice,
    workspace_can_delete: bool,
) -> Result<(CommandStatus, Vec<CommandItemResult>), String> {
    if batch.kind != DecisionKind::Missing {
        return Err("batch_kind_mismatch".into());
    }
    if choice == MissingResolutionChoice::SyncDelete && !workspace_can_delete {
        return Err("delete_disabled".into());
    }
    let selected: BTreeSet<&str> = item_ids.iter().map(String::as_str).collect();
    if selected.is_empty() {
        return Err("empty_item_ids".into());
    }
    let mut results = Vec::with_capacity(selected.len());
    let mut succeeded = 0usize;
    let mut skipped = 0usize;

    let known_ids: BTreeSet<String> = batch.items.iter().map(|i| i.item_id.clone()).collect();
    for id in &selected {
        if !known_ids.contains(*id) {
            return Err(format!("unknown_item_id:{id}"));
        }
    }

    for item in &mut batch.items {
        if !selected.contains(item.item_id.as_str()) {
            continue;
        }
        if item.resolved {
            skipped += 1;
            results.push(CommandItemResult {
                item_id: item.item_id.clone(),
                path: Some(item.path.clone()),
                status: "already_resolved".into(),
                resolved_action: None,
                error: None,
                next_step: Some("refresh_snapshot".into()),
            });
            continue;
        }
        match choice {
            MissingResolutionChoice::SyncDelete => {
                if item.protected || !item.can_delete {
                    skipped += 1;
                    results.push(CommandItemResult {
                        item_id: item.item_id.clone(),
                        path: Some(item.path.clone()),
                        status: "skipped_protected".into(),
                        resolved_action: None,
                        error: item.protection_reason.clone(),
                        next_step: Some("restore_or_inspect".into()),
                    });
                } else {
                    item.resolved = true;
                    succeeded += 1;
                    results.push(CommandItemResult {
                        item_id: item.item_id.clone(),
                        path: Some(item.path.clone()),
                        status: "completed".into(),
                        resolved_action: Some("sync_delete".into()),
                        error: None,
                        next_step: None,
                    });
                }
            }
            MissingResolutionChoice::Restore => {
                item.resolved = true;
                succeeded += 1;
                results.push(CommandItemResult {
                    item_id: item.item_id.clone(),
                    path: Some(item.path.clone()),
                    status: "completed".into(),
                    resolved_action: Some("restore".into()),
                    error: None,
                    next_step: None,
                });
            }
        }
    }
    if succeeded > 0 {
        batch.revision = batch.revision.saturating_add(1);
    }
    batch.recompute_counts();
    let status = if succeeded > 0 && skipped == 0 {
        CommandStatus::Completed
    } else if succeeded > 0 {
        CommandStatus::Partial
    } else {
        CommandStatus::Failed
    };
    Ok((status, results))
}

/// Apply a conflict-resolution decision to a frozen batch.
/// Uses `cloudsync_base::sync_decision::Item::decide` so `keep_latest` resolves ties
/// and unknown timestamps to `keep_both`.
pub fn apply_conflict_resolution(
    batch: &mut DecisionBatch,
    item_ids: &[String],
    choice: ConflictResolutionChoice,
) -> Result<(CommandStatus, Vec<CommandItemResult>), String> {
    if batch.kind != DecisionKind::Conflicts {
        return Err("batch_kind_mismatch".into());
    }
    let selected: BTreeSet<&str> = item_ids.iter().map(String::as_str).collect();
    if selected.is_empty() {
        return Err("empty_item_ids".into());
    }
    let known_ids: BTreeSet<String> = batch.items.iter().map(|i| i.item_id.clone()).collect();
    for id in &selected {
        if !known_ids.contains(*id) {
            return Err(format!("unknown_item_id:{id}"));
        }
    }
    if choice == ConflictResolutionChoice::ViewDetails {
        let results = batch
            .items
            .iter()
            .filter(|i| selected.contains(i.item_id.as_str()))
            .map(|item| CommandItemResult {
                item_id: item.item_id.clone(),
                path: Some(item.path.clone()),
                status: "inspected".into(),
                resolved_action: Some("view_details".into()),
                error: None,
                next_step: Some("choose_resolution".into()),
            })
            .collect();
        return Ok((CommandStatus::Completed, results));
    }

    let raw_choice = choice.to_decision_choice().unwrap();
    let mut results = Vec::with_capacity(selected.len());
    let mut succeeded = 0usize;
    let mut skipped = 0usize;

    for item in &mut batch.items {
        if !selected.contains(item.item_id.as_str()) {
            continue;
        }
        if item.resolved {
            skipped += 1;
            results.push(CommandItemResult {
                item_id: item.item_id.clone(),
                path: Some(item.path.clone()),
                status: "already_resolved".into(),
                resolved_action: None,
                error: None,
                next_step: Some("refresh_snapshot".into()),
            });
            continue;
        }
        if raw_choice == Choice::Local && !item.can_keep_local {
            skipped += 1;
            results.push(CommandItemResult {
                item_id: item.item_id.clone(),
                path: Some(item.path.clone()),
                status: "skipped_unsupported".into(),
                resolved_action: None,
                error: Some("local copy cannot overwrite this conflict item".into()),
                next_step: Some("choose_keep_both_or_remote".into()),
            });
            continue;
        }
        let dec = SyncDecisionItem::capture(
            &item.item_id,
            item.local_mtime.unwrap_or(item.mtime),
            item.remote_mtime.unwrap_or(0),
            item.local_size.unwrap_or(item.size),
            item.remote_size.unwrap_or(item.size),
        )
        .map(|d| d.decide(raw_choice))
        .unwrap_or(Choice::Both);

        let effective = choice_label(dec);
        item.resolved = true;
        succeeded += 1;
        results.push(CommandItemResult {
            item_id: item.item_id.clone(),
            path: Some(item.path.clone()),
            status: "completed".into(),
            resolved_action: Some(effective.into()),
            error: None,
            next_step: None,
        });
    }

    if succeeded > 0 {
        batch.revision = batch.revision.saturating_add(1);
    }
    batch.recompute_counts();
    let status = if succeeded > 0 && skipped == 0 {
        CommandStatus::Completed
    } else if succeeded > 0 {
        CommandStatus::Partial
    } else {
        CommandStatus::Failed
    };
    Ok((status, results))
}
