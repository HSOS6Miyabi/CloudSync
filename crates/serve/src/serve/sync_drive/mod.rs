//! Single-owner Linux Sync Drive coordinator and `/_cloudsync/sync/v1` API.
//!
//! Strictly additive and opt-in via `--sync-workspace <path>`. When not
//! configured, legacy `--root`, `--storage`, anonymous browsing, shares,
//! WebDAV, and S3 routes are completely unaffected.

pub mod api;
pub mod commands;
pub mod events;
pub mod watcher;
pub mod workspace;

use anyhow::{ensure, Result};
use commands::{
    apply_conflict_resolution, apply_missing_resolution, CommandAcceptedResponse, CommandAction,
    CommandItemResult, CommandRecord, CommandRequest, CommandStatus, DecisionBatch,
    DecisionBatchSummary,
};
use events::EventBus;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::Path,
    sync::{Arc, Mutex},
};
use watcher::{MissingClassification, WatcherAdapter};
use workspace::{
    check_root_health, curve_preview, now_unix_secs, resolve_under_root, validate_rel_path,
    CoordinatorState, CurvePreviewPoint, DeletePolicy, HealthStatus, LimitSettings, RootCheck,
    RootIdentity, SingleOwnerLock, SyncDirection, SyncWorkspaceConfig, WorkspaceCapabilities,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSummary {
    pub transfer_id: String,
    pub path: String,
    pub direction: String,
    pub phase: String,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    pub retry_at: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProblemSummary {
    pub problem_id: String,
    pub path: String,
    /// `"error"` (red) or `"warning"` (yellow).
    pub severity: String,
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    pub workspace_id: String,
    pub display_name: String,
    pub remote_ref: String,
    pub sync_direction: SyncDirection,
    pub delete_policy: DeletePolicy,
    pub state: CoordinatorState,
    pub generation: String,
    pub settings_revision: u64,
    pub health: HealthStatus,
    pub bound: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    pub workspace_id: String,
    pub generation: String,
    pub sequence: u64,
    pub observed_at: u64,
    pub stale: bool,
    pub state: CoordinatorState,
    pub last_success_at: Option<u64>,
    pub settings_revision: u64,
    pub sync_direction: SyncDirection,
    pub delete_policy: DeletePolicy,
    pub selected_roots: Vec<String>,
    pub health: HealthStatus,
    pub capabilities: WorkspaceCapabilities,
    pub limits: LimitSettings,
    pub curve_preview: Vec<CurvePreviewPoint>,
    pub active_transfers: Vec<TransferSummary>,
    pub problems: Vec<ProblemSummary>,
    pub decision_batches: Vec<DecisionBatchSummary>,
    pub event_cursor: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogicalItemView {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: u64,
    pub status: String,
    pub badge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_reason: Option<String>,
    pub allowed_actions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ItemsPage {
    pub workspace_id: String,
    pub generation: String,
    pub parent: String,
    pub items: Vec<LogicalItemView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub total: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsPatchRequest {
    pub expected_revision: u64,
    #[serde(default)]
    pub sync_direction: Option<SyncDirection>,
    #[serde(default)]
    pub delete_policy: Option<DeletePolicy>,
    #[serde(default)]
    pub selected_roots: Option<Vec<String>>,
    #[serde(default)]
    pub files: Option<usize>,
    #[serde(default)]
    pub threads_per_file: Option<usize>,
    #[serde(default)]
    pub threshold_mib: Option<u32>,
    #[serde(default)]
    pub growth: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsPatchResponse {
    pub workspace_id: String,
    pub settings_revision: u64,
    pub sync_direction: SyncDirection,
    pub delete_policy: DeletePolicy,
    pub selected_roots: Vec<String>,
    pub limits: LimitSettings,
    pub curve_preview: Vec<CurvePreviewPoint>,
    pub effective_from: String,
    pub capabilities: WorkspaceCapabilities,
}

#[derive(Debug)]
pub enum CommandError {
    NotFound(String),
    Conflict { code: String, message: String },
    BadRequest(String),
    Unavailable(String),
}

struct CoordinatorInner {
    config: SyncWorkspaceConfig,
    settings_revision: u64,
    state: CoordinatorState,
    stale: bool,
    accepting_writes: bool,
    last_success_at: Option<u64>,
    last_error: Option<String>,
    root_accessible: bool,
    mount_ok: bool,
    root_error: Option<String>,
    degraded_reason: Option<String>,
    active_transfers: BTreeMap<String, TransferSummary>,
    problems: BTreeMap<String, ProblemSummary>,
    decisions: BTreeMap<String, DecisionBatch>,
    commands_by_id: HashMap<String, CommandRecord>,
    commands_by_request_id: HashMap<String, String>,
    watcher: WatcherAdapter,
    unconfirmed_items: Vec<String>,
    _lock: Option<SingleOwnerLock>,
}

#[derive(Clone)]
pub struct SyncDriveHandle {
    workspace_id: String,
    generation: String,
    events: EventBus,
    inner: Arc<Mutex<CoordinatorInner>>,
}

impl SyncDriveHandle {
    pub fn open(config_path: &Path) -> Result<Self> {
        let cfg = SyncWorkspaceConfig::load(config_path)?;
        Self::from_config(cfg, true)
    }

    pub fn from_config(config: SyncWorkspaceConfig, acquire_lock: bool) -> Result<Self> {
        config.validate()?;
        let lock = if acquire_lock {
            Some(SingleOwnerLock::acquire(&config.state_dir)?)
        } else {
            fs::create_dir_all(&config.state_dir)?;
            None
        };
        let generation = format!("run-{}", uuid::Uuid::new_v4().simple());
        let workspace_id = config.workspace_id.clone();
        let root_id = RootIdentity::capture(&config.local_root).ok();
        let watcher = WatcherAdapter::new(2048, root_id);
        let events = EventBus::new(workspace_id.clone(), generation.clone());
        let now = now_unix_secs();
        let handle = Self {
            workspace_id,
            generation,
            events,
            inner: Arc::new(Mutex::new(CoordinatorInner {
                config,
                settings_revision: 1,
                state: CoordinatorState::Connecting,
                stale: true,
                accepting_writes: true,
                last_success_at: None,
                last_error: None,
                root_accessible: true,
                mount_ok: true,
                root_error: None,
                degraded_reason: None,
                active_transfers: BTreeMap::new(),
                problems: BTreeMap::new(),
                decisions: BTreeMap::new(),
                commands_by_id: HashMap::new(),
                commands_by_request_id: HashMap::new(),
                watcher,
                unconfirmed_items: Vec::new(),
                _lock: lock,
            })),
        };
        handle.refresh_root_health();
        {
            let mut inner = handle.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.root_accessible && inner.mount_ok {
                inner.state = CoordinatorState::Idle;
                inner.stale = false;
                inner.last_success_at = Some(now);
            } else {
                inner.state = CoordinatorState::Retrying;
                inner.stale = true;
            }
        }
        handle.events.publish(
            "state_changed",
            json!({
                "state": handle.state(),
                "generation": handle.generation(),
            }),
        );
        Ok(handle)
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn state(&self) -> CoordinatorState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    pub fn set_state(&self, state: CoordinatorState) {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.state == state {
                return;
            }
            inner.state = state;
            if state == CoordinatorState::Idle {
                inner.last_success_at = Some(now_unix_secs());
                inner.stale = false;
            }
        }
        self.events.publish("state_changed", json!({ "state": state }));
    }

    pub fn summary(&self) -> WorkspaceSummary {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        WorkspaceSummary {
            workspace_id: inner.config.workspace_id.clone(),
            display_name: inner.config.display_name.clone(),
            remote_ref: inner.config.remote_ref.clone(),
            sync_direction: inner.config.sync_direction,
            delete_policy: inner.config.delete_policy,
            state: inner.state,
            generation: self.generation.clone(),
            settings_revision: inner.settings_revision,
            health: Self::health_of(&inner),
            bound: true,
        }
    }

    fn health_of(inner: &CoordinatorInner) -> HealthStatus {
        HealthStatus {
            web_alive: true,
            sync_ready: inner.state != CoordinatorState::Stopped
                && inner.state != CoordinatorState::Connecting
                && inner.root_accessible
                && inner.mount_ok,
            root_accessible: inner.root_accessible,
            mount_ok: inner.mount_ok,
            root_error: inner.root_error.clone(),
            last_success_at: inner.last_success_at,
            last_error: inner.last_error.clone(),
            degraded_reason: inner.degraded_reason.clone(),
        }
    }

    pub fn snapshot(&self) -> WorkspaceSnapshot {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let limits = inner.config.limits.to_limits();
        let seq = self.events.current_sequence();
        WorkspaceSnapshot {
            workspace_id: inner.config.workspace_id.clone(),
            generation: self.generation.clone(),
            sequence: seq,
            observed_at: now_unix_secs(),
            stale: inner.stale,
            state: inner.state,
            last_success_at: inner.last_success_at,
            settings_revision: inner.settings_revision,
            sync_direction: inner.config.sync_direction,
            delete_policy: inner.config.delete_policy,
            selected_roots: inner.config.selected_roots.clone(),
            health: Self::health_of(&inner),
            capabilities: WorkspaceCapabilities::for_config(&inner.config),
            limits: inner.config.limits.clone(),
            curve_preview: curve_preview(limits),
            active_transfers: inner.active_transfers.values().cloned().collect(),
            problems: inner.problems.values().cloned().collect(),
            decision_batches: inner
                .decisions
                .values()
                .map(DecisionBatchSummary::from)
                .collect(),
            event_cursor: seq,
        }
    }

    pub fn get_decision(&self, batch_id: &str) -> Option<DecisionBatch> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decisions
            .get(batch_id)
            .cloned()
    }

    /// Stage a frozen decision batch (missing or conflict) into the coordinator
    /// and update workspace state to `awaiting_decision` if unresolved.
    pub fn stage_decision_batch(&self, batch: DecisionBatch) {
        let batch_id = batch.batch_id.clone();
        let revision = batch.revision;
        let kind = batch.kind;
        let unresolved = batch.unresolved_count();
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for item in &batch.items {
                if !item.resolved {
                    let pid = format!("{batch_id}:{}", item.item_id);
                    inner.problems.insert(
                        pid.clone(),
                        ProblemSummary {
                            problem_id: pid,
                            path: item.path.clone(),
                            severity: "warning".into(),
                            kind: match kind {
                                commands::DecisionKind::Missing => "missing".into(),
                                commands::DecisionKind::Conflicts => "conflict".into(),
                            },
                            message: item
                                .protection_reason
                                .clone()
                                .unwrap_or_else(|| "awaiting user decision".into()),
                            batch_id: Some(batch_id.clone()),
                            actions: batch.allowed_choices.clone(),
                        },
                    );
                }
            }
            inner.decisions.insert(batch_id.clone(), batch);
            if unresolved > 0 && inner.state != CoordinatorState::Stopped {
                inner.state = CoordinatorState::AwaitingDecision;
            }
        }
        self.events.publish(
            "decision_updated",
            json!({
                "batch_id": batch_id,
                "kind": kind,
                "revision": revision,
                "unresolved": unresolved,
            }),
        );
    }

    pub fn record_problem(&self, problem: ProblemSummary) {
        let pid = problem.problem_id.clone();
        let severity = problem.severity.clone();
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .problems
            .insert(pid.clone(), problem);
        self.events.publish(
            "problem_updated",
            json!({ "problem_id": pid, "severity": severity }),
        );
    }

    pub fn record_transfer(&self, transfer: TransferSummary) {
        let tid = transfer.transfer_id.clone();
        let phase = transfer.phase.clone();
        let bytes_done = transfer.bytes_done;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_transfers
            .insert(tid.clone(), transfer);
        self.events.publish(
            "transfer_progress",
            json!({
                "transfer_id": tid,
                "phase": phase,
                "bytes_done": bytes_done,
            }),
        );
    }

    /// Check root accessibility and mount identity; refuses delete propagation
    /// when unmounted, inaccessible, or device/inode identity changed.
    pub fn refresh_root_health(&self) -> RootCheck {
        let (root, expected) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                inner.config.local_root.clone(),
                inner.watcher.expected_root().cloned(),
            )
        };
        let check = check_root_health(expected.as_ref(), &root);
        let mut emit_warning = None;
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match &check {
                RootCheck::Accessible(id) => {
                    if inner.watcher.expected_root().is_none() {
                        inner.watcher.set_expected_root(id.clone());
                    }
                    inner.root_accessible = true;
                    inner.mount_ok = true;
                    inner.root_error = None;
                    inner.degraded_reason = None;
                }
                RootCheck::MountChanged { .. } => {
                    let msg = "workspace mount identity changed; deletes suspended".to_owned();
                    inner.root_accessible = true;
                    inner.mount_ok = false;
                    inner.root_error = Some(msg.clone());
                    inner.degraded_reason = Some("mount_changed".into());
                    inner.stale = true;
                    inner.state = CoordinatorState::Retrying;
                    emit_warning = Some(msg);
                }
                RootCheck::Inaccessible { reason } => {
                    let msg = format!("workspace root inaccessible: {reason}");
                    inner.root_accessible = false;
                    inner.mount_ok = false;
                    inner.root_error = Some(msg.clone());
                    inner.degraded_reason = Some("root_inaccessible".into());
                    inner.stale = true;
                    inner.state = CoordinatorState::Retrying;
                    emit_warning = Some(msg);
                }
            }
        }
        if let Some(reason) = emit_warning {
            self.events
                .publish("mount_warning", json!({ "reason": reason }));
        }
        check
    }

    /// Safely classify observed missing paths. When the root is unmounted or
    /// inaccessible, returns `RefusedMountLoss` and NEVER creates a delete batch.
    pub fn classify_missing_with_guard(
        &self,
        observed_missing: Vec<String>,
    ) -> MissingClassification {
        let (root, res) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let root = inner.config.local_root.clone();
            let res = inner.watcher.classify_missing(&root, observed_missing);
            match &res {
                MissingClassification::VerifiedMissing(_) => {
                    inner.root_accessible = true;
                    inner.mount_ok = true;
                    inner.root_error = None;
                }
                MissingClassification::RefusedMountLoss { reason } => {
                    inner.root_accessible = false;
                    inner.mount_ok = false;
                    inner.root_error = Some(reason.clone());
                    inner.degraded_reason = Some("mount_loss_delete_refused".into());
                    inner.stale = true;
                    inner.state = CoordinatorState::Retrying;
                }
            }
            (root, res)
        };
        if let MissingClassification::RefusedMountLoss { ref reason } = res {
            self.events.publish(
                "mount_warning",
                json!({
                    "root_hint": root.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                    "reason": reason,
                    "deletes_refused": true,
                }),
            );
        }
        res
    }

    /// Simulate/override expected root identity for mount-change testing or recovery.
    pub fn set_expected_root_identity(&self, id: RootIdentity) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .watcher
            .set_expected_root(id);
    }

    /// Paginated logical directory listing with precomputed status, badge,
    /// ancestor problem rollup (error > warning > active > ok), and allowed actions.
    pub fn list_items(
        &self,
        parent_raw: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ItemsPage, CommandError> {
        let clean_parent = validate_rel_path(parent_raw)
            .map_err(|e| CommandError::BadRequest(format!("{e:#}")))?;
        let offset = match cursor {
            None | Some("") => 0usize,
            Some(c) => c
                .parse::<usize>()
                .map_err(|_| CommandError::BadRequest("invalid cursor".into()))?,
        };
        let page_limit = limit.clamp(1, 500);

        let (root, selected_roots, problems, transfers, ws_state, can_write, can_delete) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let can_write = matches!(
                inner.config.sync_direction,
                SyncDirection::Bidirectional | SyncDirection::UploadOnly
            );
            let can_delete =
                can_write && !matches!(inner.config.delete_policy, DeletePolicy::NeverDelete);
            (
                inner.config.local_root.clone(),
                inner.config.selected_roots.clone(),
                inner.problems.values().cloned().collect::<Vec<_>>(),
                inner
                    .active_transfers
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                inner.state,
                can_write,
                can_delete,
            )
        };

        let dir_path = resolve_under_root(&root, &clean_parent)
            .map_err(|e| CommandError::BadRequest(format!("{e:#}")))?;
        let meta = fs::symlink_metadata(&dir_path)
            .map_err(|e| CommandError::NotFound(format!("directory inaccessible: {e}")))?;
        if !meta.is_dir() {
            return Err(CommandError::BadRequest("path is not a directory".into()));
        }

        let mut raw_entries = Vec::new();
        let read_dir = fs::read_dir(&dir_path)
            .map_err(|e| CommandError::Unavailable(format!("cannot read directory: {e}")))?;
        for entry in read_dir {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.to_ascii_lowercase().starts_with(".cloudsync") {
                continue;
            }
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if !m.is_file() && !m.is_dir() {
                continue;
            }
            let rel = if clean_parent.is_empty() {
                name.clone()
            } else {
                format!("{clean_parent}/{name}")
            };
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let is_dir = m.is_dir();
            let in_scope = selected_roots.is_empty()
                || selected_roots.iter().any(|r| {
                    rel == *r
                        || rel.starts_with(&format!("{r}/"))
                        || (is_dir && r.starts_with(&format!("{rel}/")))
                });
            let (status, badge, reason, excluded_reason) = classify_entry_status(
                &rel,
                is_dir,
                in_scope,
                ws_state,
                &problems,
                &transfers,
            );
            let mut allowed_actions = vec!["preview".into(), "download".into()];
            if can_write && in_scope && status != "excluded" {
                allowed_actions.push("sync_now".into());
            }
            if status == "conflict" {
                allowed_actions.push("resolve_conflict".into());
            } else if status == "error" {
                allowed_actions.push("retry".into());
            }
            if can_delete && in_scope {
                allowed_actions.push("delete".into());
            }
            raw_entries.push(LogicalItemView {
                name,
                path: rel,
                is_dir,
                size: if is_dir { 0 } else { m.len() },
                mtime,
                status,
                badge,
                reason,
                excluded_reason,
                allowed_actions,
            });
        }
        // Directories first, then case-preserving lexicographical order.
        raw_entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        let total = raw_entries.len();
        let end = offset.saturating_add(page_limit).min(total);
        let items = if offset < total {
            raw_entries[offset..end].to_vec()
        } else {
            Vec::new()
        };
        let next_cursor = if end < total {
            Some(end.to_string())
        } else {
            None
        };
        Ok(ItemsPage {
            workspace_id: self.workspace_id.clone(),
            generation: self.generation.clone(),
            parent: clean_parent,
            items,
            next_cursor,
            total,
        })
    }

    /// Submit a typed command with idempotency key `request_id` and generation
    /// / revision validation.
    pub fn submit_command(
        &self,
        req: CommandRequest,
    ) -> Result<CommandAcceptedResponse, CommandError> {
        if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
            return Err(CommandError::BadRequest(
                "request_id must be 1..=128 non-empty characters".into(),
            ));
        }

        let mut publish_events: Vec<(String, serde_json::Value)> = Vec::new();
        let response = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Idempotent replay MUST return the original command_id without re-executing.
            if let Some(existing_id) = inner.commands_by_request_id.get(&req.request_id) {
                let rec = inner.commands_by_id.get(existing_id).unwrap();
                return Ok(CommandAcceptedResponse {
                    command_id: rec.command_id.clone(),
                    request_id: rec.request_id.clone(),
                    status: rec.status,
                    replayed: true,
                });
            }

            if req.generation != self.generation {
                return Err(CommandError::Conflict {
                    code: "stale_generation".into(),
                    message: format!(
                        "expected generation '{}', current is '{}'",
                        req.generation, self.generation
                    ),
                });
            }
            if !inner.accepting_writes && req.action.is_write_action() {
                return Err(CommandError::Unavailable(
                    "workspace is shutting down and no longer accepting write commands".into(),
                ));
            }

            let workspace_can_delete = matches!(
                inner.config.sync_direction,
                SyncDirection::Bidirectional | SyncDirection::UploadOnly
            ) && !matches!(inner.config.delete_policy, DeletePolicy::NeverDelete);

            let status: CommandStatus;
            let mut results: Vec<CommandItemResult> = Vec::new();
            let mut error: Option<String> = None;

            match &req.action {
                CommandAction::Pause => {
                    inner.state = CoordinatorState::Paused;
                    status = CommandStatus::Completed;
                    publish_events.push(("state_changed".into(), json!({ "state": "paused" })));
                }
                CommandAction::Resume => {
                    inner.state = if inner.decisions.values().any(|b| !b.resolved) {
                        CoordinatorState::AwaitingDecision
                    } else {
                        CoordinatorState::Idle
                    };
                    status = CommandStatus::Completed;
                    publish_events.push((
                        "state_changed".into(),
                        json!({ "state": inner.state }),
                    ));
                }
                CommandAction::SyncNow => {
                    if inner.state == CoordinatorState::Paused {
                        return Err(CommandError::Conflict {
                            code: "workspace_paused".into(),
                            message: "resume workspace before starting sync_now".into(),
                        });
                    }
                    inner.state = CoordinatorState::Checking;
                    status = CommandStatus::Accepted;
                    publish_events.push(("state_changed".into(), json!({ "state": "checking" })));
                }
                CommandAction::VerifyUpload { item_ids } => {
                    status = CommandStatus::Accepted;
                    for id in item_ids.as_deref().unwrap_or(&[]) {
                        results.push(CommandItemResult {
                            item_id: id.clone(),
                            path: None,
                            status: "queued_verification".into(),
                            resolved_action: Some("verify_upload".into()),
                            error: None,
                            next_step: None,
                        });
                    }
                }
                CommandAction::Retry { item_ids } => {
                    status = CommandStatus::Accepted;
                    for id in item_ids.as_deref().unwrap_or(&[]) {
                        results.push(CommandItemResult {
                            item_id: id.clone(),
                            path: None,
                            status: "queued_retry".into(),
                            resolved_action: Some("retry".into()),
                            error: None,
                            next_step: None,
                        });
                    }
                }
                CommandAction::Cancel { transfer_id } => {
                    if let Some(tid) = transfer_id {
                        inner.active_transfers.remove(tid);
                        results.push(CommandItemResult {
                            item_id: tid.clone(),
                            path: None,
                            status: "cancelled".into(),
                            resolved_action: Some("cancel".into()),
                            error: None,
                            next_step: None,
                        });
                    } else {
                        inner.active_transfers.clear();
                    }
                    status = CommandStatus::Completed;
                }
                CommandAction::ResolveMissing {
                    batch_id,
                    expected_revision,
                    item_ids,
                    choice,
                } => {
                    let Some(batch) = inner.decisions.get_mut(batch_id) else {
                        return Err(CommandError::Conflict {
                            code: "batch_not_found".into(),
                            message: format!("decision batch '{batch_id}' not found"),
                        });
                    };
                    if batch.revision != *expected_revision {
                        return Err(CommandError::Conflict {
                            code: "stale_revision".into(),
                            message: format!(
                                "batch '{batch_id}' revision mismatch: expected {expected_revision}, current {}",
                                batch.revision
                            ),
                        });
                    }
                    match apply_missing_resolution(batch, item_ids, *choice, workspace_can_delete) {
                        Ok((st, res)) => {
                            status = st;
                            results = res;
                            let new_rev = batch.revision;
                            let unresolved = batch.unresolved_count();
                            for r in &results {
                                if r.status == "completed" {
                                    inner.problems.remove(&format!("{batch_id}:{}", r.item_id));
                                }
                            }
                            if !inner.decisions.values().any(|b| !b.resolved)
                                && inner.state == CoordinatorState::AwaitingDecision
                            {
                                inner.state = CoordinatorState::Idle;
                                inner.last_success_at = Some(now_unix_secs());
                            }
                            publish_events.push((
                                "decision_updated".into(),
                                json!({
                                    "batch_id": batch_id,
                                    "revision": new_rev,
                                    "unresolved": unresolved,
                                }),
                            ));
                        }
                        Err(code) if code == "delete_disabled" => {
                            return Err(CommandError::Conflict {
                                code,
                                message: "delete is disabled by workspace policy".into(),
                            });
                        }
                        Err(msg) => {
                            return Err(CommandError::BadRequest(msg));
                        }
                    }
                }
                CommandAction::ResolveConflicts {
                    batch_id,
                    expected_revision,
                    item_ids,
                    choice,
                } => {
                    let Some(batch) = inner.decisions.get_mut(batch_id) else {
                        return Err(CommandError::Conflict {
                            code: "batch_not_found".into(),
                            message: format!("decision batch '{batch_id}' not found"),
                        });
                    };
                    if batch.revision != *expected_revision {
                        return Err(CommandError::Conflict {
                            code: "stale_revision".into(),
                            message: format!(
                                "batch '{batch_id}' revision mismatch: expected {expected_revision}, current {}",
                                batch.revision
                            ),
                        });
                    }
                    match apply_conflict_resolution(batch, item_ids, *choice) {
                        Ok((st, res)) => {
                            status = st;
                            results = res;
                            let new_rev = batch.revision;
                            let unresolved = batch.unresolved_count();
                            for r in &results {
                                if r.status == "completed" {
                                    inner.problems.remove(&format!("{batch_id}:{}", r.item_id));
                                }
                            }
                            if !inner.decisions.values().any(|b| !b.resolved)
                                && inner.state == CoordinatorState::AwaitingDecision
                            {
                                inner.state = CoordinatorState::Idle;
                                inner.last_success_at = Some(now_unix_secs());
                            }
                            publish_events.push((
                                "decision_updated".into(),
                                json!({
                                    "batch_id": batch_id,
                                    "revision": new_rev,
                                    "unresolved": unresolved,
                                }),
                            ));
                        }
                        Err(msg) => {
                            return Err(CommandError::BadRequest(msg));
                        }
                    }
                }
            }

            if status == CommandStatus::Failed && error.is_none() {
                error = Some("no items were executable".into());
            }

            let command_id = format!("cmd-{}", uuid::Uuid::new_v4().simple());
            let now = now_unix_secs();
            let record = CommandRecord {
                command_id: command_id.clone(),
                request_id: req.request_id.clone(),
                workspace_id: self.workspace_id.clone(),
                generation: self.generation.clone(),
                kind: req.action.kind_name().to_owned(),
                status,
                results,
                error,
                created_at: now,
                updated_at: now,
            };
            inner
                .commands_by_request_id
                .insert(req.request_id.clone(), command_id.clone());
            inner.commands_by_id.insert(command_id.clone(), record);
            publish_events.push((
                "command_updated".into(),
                json!({
                    "command_id": command_id,
                    "kind": req.action.kind_name(),
                    "status": status,
                }),
            ));
            CommandAcceptedResponse {
                command_id,
                request_id: req.request_id,
                status,
                replayed: false,
            }
        };

        for (kind, payload) in publish_events {
            self.events.publish(kind, payload);
        }
        Ok(response)
    }

    pub fn get_command(&self, command_id: &str) -> Option<CommandRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .commands_by_id
            .get(command_id)
            .cloned()
    }

    /// Optimistic partial update of workspace settings with curve preview
    /// computed directly via `cloudsync_base::transfer::limits::Limits::threads_for`.
    pub fn patch_settings(
        &self,
        patch: SettingsPatchRequest,
    ) -> Result<SettingsPatchResponse, CommandError> {
        let resp = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !inner.accepting_writes {
                return Err(CommandError::Unavailable(
                    "workspace is shutting down".into(),
                ));
            }
            if inner.settings_revision != patch.expected_revision {
                return Err(CommandError::Conflict {
                    code: "stale_revision".into(),
                    message: format!(
                        "settings revision mismatch: expected {}, current {}",
                        patch.expected_revision, inner.settings_revision
                    ),
                });
            }

            let mut candidate_limits = inner.config.limits.clone();
            if let Some(v) = patch.files {
                candidate_limits.files = v;
            }
            if let Some(v) = patch.threads_per_file {
                candidate_limits.threads_per_file = v;
            }
            if let Some(v) = patch.threshold_mib {
                candidate_limits.threshold_mib = v;
            }
            if let Some(v) = patch.growth {
                candidate_limits.growth = v;
            }
            let validated_limits = candidate_limits
                .validate()
                .map_err(|e| CommandError::BadRequest(format!("{e:#}")))?;

            let mut candidate_roots = inner.config.selected_roots.clone();
            if let Some(roots) = patch.selected_roots {
                let mut clean_roots = Vec::with_capacity(roots.len());
                for r in roots {
                    let clean = validate_rel_path(&r)
                        .map_err(|e| CommandError::BadRequest(format!("{e:#}")))?;
                    if clean.is_empty() {
                        return Err(CommandError::BadRequest(
                            "selected_roots entries must be non-empty relative paths".into(),
                        ));
                    }
                    clean_roots.push(clean);
                }
                candidate_roots = clean_roots;
            }

            if let Some(dir) = patch.sync_direction {
                inner.config.sync_direction = dir;
            }
            if let Some(pol) = patch.delete_policy {
                inner.config.delete_policy = pol;
            }
            inner.config.selected_roots = candidate_roots;
            inner.config.limits = candidate_limits;
            inner.settings_revision = inner.settings_revision.saturating_add(1);

            SettingsPatchResponse {
                workspace_id: inner.config.workspace_id.clone(),
                settings_revision: inner.settings_revision,
                sync_direction: inner.config.sync_direction,
                delete_policy: inner.config.delete_policy,
                selected_roots: inner.config.selected_roots.clone(),
                limits: inner.config.limits.clone(),
                curve_preview: curve_preview(validated_limits),
                effective_from: "next_scheduled_transfer".into(),
                capabilities: WorkspaceCapabilities::for_config(&inner.config),
            }
        };
        self.events.publish(
            "settings_updated",
            json!({
                "settings_revision": resp.settings_revision,
                "limits": resp.limits,
            }),
        );
        Ok(resp)
    }

    /// Graceful shutdown drain: stops accepting new write commands, marks
    /// coordinator `stopped`, persists unconfirmed transfers & pending review
    /// metadata to `state_dir/unconfirmed.json`, and releases the owner lock.
    pub fn shutdown_drain(&self) -> Result<()> {
        let (state_dir, payload) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.accepting_writes = false;
            inner.state = CoordinatorState::Stopped;
            let active_paths: Vec<String> = inner
                .active_transfers
                .values()
                .map(|t| t.path.clone())
                .collect();
            for path in active_paths {
                if !inner.unconfirmed_items.contains(&path) {
                    inner.unconfirmed_items.push(path);
                }
            }
            let payload = json!({
                "workspace_id": inner.config.workspace_id,
                "generation": self.generation,
                "stopped_at": now_unix_secs(),
                "unconfirmed_items": inner.unconfirmed_items,
                "pending_batches": inner.decisions.values().filter(|b| !b.resolved).map(|b| &b.batch_id).collect::<Vec<_>>(),
            });
            let state_dir = inner.config.state_dir.clone();
            inner._lock.take();
            (state_dir, payload)
        };
        ensure!(state_dir.is_dir(), "workspace state dir missing on shutdown");
        let target = state_dir.join("unconfirmed.json");
        let tmp = state_dir.join("unconfirmed.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&payload)?)?;
        fs::rename(&tmp, &target)?;
        self.events.publish(
            "state_changed",
            json!({ "state": "stopped", "shutdown": true }),
        );
        Ok(())
    }
}

fn classify_entry_status(
    rel: &str,
    is_dir: bool,
    in_scope: bool,
    ws_state: CoordinatorState,
    problems: &[ProblemSummary],
    transfers: &[TransferSummary],
) -> (String, String, Option<String>, Option<String>) {
    if !in_scope {
        return (
            "out_of_scope".into(),
            "muted".into(),
            Some("outside selected_roots".into()),
            Some("out_of_scope".into()),
        );
    }
    let prefix = format!("{rel}/");
    let mut has_error = false;
    let mut has_warning = false;
    let mut warning_kind = None;
    let mut first_msg = None;

    for p in problems {
        let matches = p.path == rel || (is_dir && p.path.starts_with(&prefix));
        if !matches {
            continue;
        }
        if p.severity == "error" {
            has_error = true;
            first_msg = Some(p.message.clone());
        } else {
            has_warning = true;
            if warning_kind.is_none() {
                warning_kind = Some(p.kind.clone());
            }
            if first_msg.is_none() {
                first_msg = Some(p.message.clone());
            }
        }
    }
    if has_error {
        return ("error".into(), "error".into(), first_msg, None);
    }
    if has_warning {
        let st = match warning_kind.as_deref() {
            Some("conflict") => "conflict",
            Some("missing") => "missing",
            _ => "warning",
        };
        return (st.into(), "warning".into(), first_msg, None);
    }
    if transfers
        .iter()
        .any(|t| t.path == rel || (is_dir && t.path.starts_with(&prefix)))
    {
        return ("syncing".into(), "active".into(), None, None);
    }
    if ws_state == CoordinatorState::Paused {
        return (
            "paused".into(),
            "muted".into(),
            Some("workspace paused".into()),
            None,
        );
    }
    ("synced".into(), "ok".into(), None, None)
}
