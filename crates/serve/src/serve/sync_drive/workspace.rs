//! Explicit workspace configuration, server-side path safety, mount-loss
//! detection, capability descriptors, and curve preview helpers.
//!
//! Strictly avoids Windows-only APIs (registry, DPAPI, WinUI, CFAPI) on Linux.
//! All OS-specific metadata lookups are cleanly gated with `#[cfg(...)]`.

use cloudsync_base::transfer::Limits;
use anyhow::{bail, ensure, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const CURVE_PREVIEW_MIB: [u64; 4] = [1, 100, 1_000, 10_000];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    Bidirectional,
    UploadOnly,
    DownloadOnly,
    ReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletePolicy {
    AskMissing,
    SyncObserved,
    NeverDelete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinatorState {
    Connecting,
    Checking,
    Syncing,
    Idle,
    Paused,
    Retrying,
    AwaitingDecision,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitSettings {
    pub files: usize,
    pub threads_per_file: usize,
    pub threshold_mib: u32,
    pub growth: u32,
}

impl Default for LimitSettings {
    fn default() -> Self {
        Self::from_limits(Limits::default())
    }
}

impl LimitSettings {
    pub fn from_limits(l: Limits) -> Self {
        Self {
            files: l.files,
            threads_per_file: l.threads_per_file,
            threshold_mib: l.threshold_mib,
            growth: l.growth,
        }
    }

    pub fn to_limits(&self) -> Limits {
        Limits {
            files: self.files,
            threads_per_file: self.threads_per_file,
            threshold_mib: self.threshold_mib,
            growth: self.growth,
        }
    }

    pub fn validate(&self) -> Result<Limits> {
        let l = self.to_limits();
        l.validate()?;
        Ok(l)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurvePreviewPoint {
    pub size_mib: u64,
    pub threads: usize,
}

/// Compute concurrency curve preview points directly via `cloudsync_base::transfer::limits`.
pub fn curve_preview(limits: Limits) -> Vec<CurvePreviewPoint> {
    CURVE_PREVIEW_MIB
        .into_iter()
        .map(|size_mib| CurvePreviewPoint {
            size_mib,
            threads: limits.threads_for(size_mib << 20),
        })
        .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncWorkspaceConfig {
    pub workspace_id: String,
    pub display_name: String,
    pub local_root: PathBuf,
    pub state_dir: PathBuf,
    pub remote_ref: String,
    #[serde(default)]
    pub selected_roots: Vec<String>,
    #[serde(default = "default_sync_direction")]
    pub sync_direction: SyncDirection,
    #[serde(default = "default_delete_policy")]
    pub delete_policy: DeletePolicy,
    #[serde(default)]
    pub limits: LimitSettings,
    #[serde(default = "default_capability_version")]
    pub capability_version: u32,
}

fn default_sync_direction() -> SyncDirection {
    SyncDirection::Bidirectional
}

fn default_delete_policy() -> DeletePolicy {
    DeletePolicy::AskMissing
}

fn default_capability_version() -> u32 {
    1
}

impl SyncWorkspaceConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read sync workspace config {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse sync workspace config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_workspace_id(&self.workspace_id),
            "invalid workspace_id '{}'",
            self.workspace_id
        );
        ensure!(
            !self.display_name.trim().is_empty() && self.display_name.len() <= 128,
            "invalid display_name"
        );
        ensure!(
            !self.remote_ref.trim().is_empty()
                && self.remote_ref.len() <= 256
                && !looks_like_secret(&self.remote_ref),
            "remote_ref must be a non-secret identifier"
        );
        ensure!(
            self.local_root.is_absolute(),
            "local_root must be an absolute server-side path"
        );
        ensure!(
            self.state_dir.is_absolute(),
            "state_dir must be an absolute server-side path"
        );
        ensure!(
            self.local_root.is_dir(),
            "local_root does not exist or is not a directory"
        );
        outside_root(&self.local_root, &self.state_dir)?;
        for root in &self.selected_roots {
            let clean = validate_rel_path(root)?;
            ensure!(!clean.is_empty(), "selected_roots entry must not be empty");
        }
        self.limits.validate()?;
        Ok(())
    }
}

pub fn valid_workspace_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn looks_like_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("password=")
        || lower.contains("secret=")
        || lower.contains("token=")
        || lower.contains("authorization:")
        || lower.contains("://") && lower.contains('@')
}

/// Ensure `state` (and its closest existing ancestor) lies strictly outside `root`.
pub fn outside_root(root: &Path, state: &Path) -> Result<()> {
    let canon_root = root.canonicalize().context("canonicalize workspace root")?;
    let abs_state = std::path::absolute(state).context("absolutize state directory")?;
    let mut candidate = abs_state.as_path();
    loop {
        match candidate.canonicalize() {
            Ok(existing) => {
                ensure!(
                    !existing.starts_with(&canon_root),
                    "workspace state_dir must be strictly outside local_root"
                );
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure!(candidate.file_name().is_some(), "invalid state_dir path");
                candidate = candidate.parent().ok_or(e)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Validate a browser-supplied relative logical path.
///
/// Rejects absolute paths, drive letters, backslashes, `.` / `..` segments,
/// NUL bytes, and internal `.cloudsync` paths. Preserves original case.
pub fn validate_rel_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    ensure!(!raw.contains('\0'), "path contains NUL byte");
    ensure!(!raw.contains('\\'), "path must use forward slashes");
    ensure!(!raw.starts_with('/'), "absolute path forbidden");
    if raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        bail!("drive-qualified absolute path forbidden");
    }
    let trimmed = raw.trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "invalid relative path");
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "path traversal or empty segment forbidden"
        );
        ensure!(
            !seg.to_ascii_lowercase().starts_with(".cloudsync"),
            "internal metadata path forbidden"
        );
        parts.push(seg);
    }
    ensure!(parts.len() <= 128, "path depth exceeds limit");
    let normalized = parts.join("/");
    ensure!(
        cloudsync_base::model::valid_path(&normalized),
        "invalid workspace relative path"
    );
    Ok(normalized)
}

/// Resolve a relative logical path strictly beneath `root`, refusing any
/// traversal, absolute component, or symlink escaping `root`.
pub fn resolve_under_root(root: &Path, rel: &str) -> Result<PathBuf> {
    let clean = validate_rel_path(rel)?;
    let canon_root = root
        .canonicalize()
        .context("workspace root is inaccessible")?;
    if clean.is_empty() {
        return Ok(canon_root);
    }
    let mut current = canon_root.clone();
    for seg in clean.split('/') {
        let candidate = current.join(seg);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "symbolic link traversal forbidden"
                );
                // Double-check parent containment after resolving component.
                let component = candidate.components().next_back();
                ensure!(
                    matches!(component, Some(Component::Normal(_))),
                    "invalid path component"
                );
                current = candidate;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                current = candidate;
            }
            Err(e) => return Err(e).context("inspect path component"),
        }
    }
    // Verify canonical path for existing prefix remains inside canon_root.
    let mut check = current.as_path();
    loop {
        match check.canonicalize() {
            Ok(existing) => {
                ensure!(
                    existing.starts_with(&canon_root),
                    "resolved path escapes workspace root"
                );
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                check = check.parent().context("path escaped filesystem root")?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(current)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootIdentity {
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(not(unix))]
    pub canonical_path: String,
}

impl RootIdentity {
    pub fn capture(root: &Path) -> Result<Self> {
        let canon = root.canonicalize().context("canonicalize workspace root")?;
        let meta = fs::metadata(&canon).context("stat workspace root")?;
        ensure!(meta.is_dir(), "workspace root is not a directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(Self {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                canonical_path: canon.to_string_lossy().into_owned(),
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootCheck {
    Accessible(RootIdentity),
    MountChanged {
        expected: RootIdentity,
        actual: RootIdentity,
    },
    Inaccessible {
        reason: String,
    },
}

/// Verify root accessibility and mount identity before any delete classification.
pub fn check_root_health(expected: Option<&RootIdentity>, root: &Path) -> RootCheck {
    match RootIdentity::capture(root) {
        Ok(actual) => {
            if let Some(exp) = expected {
                if exp != &actual {
                    return RootCheck::MountChanged {
                        expected: exp.clone(),
                        actual,
                    };
                }
            }
            RootCheck::Accessible(actual)
        }
        Err(e) => RootCheck::Inaccessible {
            reason: format!("{e:#}"),
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthStatus {
    pub web_alive: bool,
    pub sync_ready: bool,
    pub root_accessible: bool,
    pub mount_ok: bool,
    pub root_error: Option<String>,
    pub last_success_at: Option<u64>,
    pub last_error: Option<String>,
    pub degraded_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityItem {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CapabilityItem {
    pub fn yes() -> Self {
        Self {
            supported: true,
            reason_code: None,
            detail: None,
        }
    }

    pub fn no(reason_code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            supported: false,
            reason_code: Some(reason_code.into()),
            detail: Some(detail.into()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceCapabilities {
    pub multi_file: CapabilityItem,
    pub single_file_upload: CapabilityItem,
    pub single_file_download: CapabilityItem,
    pub cross_version_delta: CapabilityItem,
    pub resumable_upload: CapabilityItem,
    pub selective_sync: CapabilityItem,
    pub preprocessor: CapabilityItem,
    pub history: CapabilityItem,
    pub on_demand_cache: CapabilityItem,
    pub recycle_bin: CapabilityItem,
    pub delete: CapabilityItem,
    pub conflict_resolution: CapabilityItem,
}

impl WorkspaceCapabilities {
    pub fn for_config(cfg: &SyncWorkspaceConfig) -> Self {
        let can_write = matches!(
            cfg.sync_direction,
            SyncDirection::Bidirectional | SyncDirection::UploadOnly
        );
        let can_delete =
            can_write && !matches!(cfg.delete_policy, DeletePolicy::NeverDelete);
        Self {
            multi_file: CapabilityItem::yes(),
            single_file_upload: if can_write {
                CapabilityItem::yes()
            } else {
                CapabilityItem::no("read_only_direction", "workspace direction disables uploads")
            },
            single_file_download: if cfg.sync_direction != SyncDirection::UploadOnly {
                CapabilityItem::yes()
            } else {
                CapabilityItem::no("upload_only_direction", "workspace direction is upload-only")
            },
            cross_version_delta: CapabilityItem::no(
                "not_supported",
                "backend publishes full new versions; parallel chunks are not cross-version delta",
            ),
            resumable_upload: if can_write {
                CapabilityItem::yes()
            } else {
                CapabilityItem::no("read_only_direction", "uploads are disabled")
            },
            selective_sync: CapabilityItem::yes(),
            preprocessor: CapabilityItem::no(
                "not_configured",
                "configure preprocessor policy explicitly before enabling transforms",
            ),
            history: CapabilityItem::no(
                "unverified_backend",
                "version history requires explicit backend capability verification",
            ),
            on_demand_cache: CapabilityItem::no(
                "linux_no_cfapi",
                "filesystem-level on-demand hydration is not enabled in this build",
            ),
            recycle_bin: CapabilityItem::no(
                "not_supported",
                "recycle bin restoration is not verified for this workspace",
            ),
            delete: if can_delete {
                CapabilityItem::yes()
            } else {
                CapabilityItem::no(
                    "delete_disabled",
                    "workspace direction or delete_policy disables remote deletion",
                )
            },
            conflict_resolution: if cfg.sync_direction == SyncDirection::Bidirectional {
                CapabilityItem::yes()
            } else {
                CapabilityItem::no(
                    "non_bidirectional",
                    "interactive conflict resolution applies to bidirectional workspaces",
                )
            },
        }
    }
}

/// Exclusive advisory lock ensuring a single coordinator owns a workspace state dir.
pub struct SingleOwnerLock {
    _file: File,
    pub path: PathBuf,
}

impl SingleOwnerLock {
    pub fn acquire(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("create workspace state dir {}", state_dir.display()))?;
        let path = state_dir.join("sync-drive.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open workspace lock {}", path.display()))?;
        file.try_lock_exclusive()
            .with_context(|| format!("workspace state dir already owned: {}", state_dir.display()))?;
        Ok(Self { _file: file, path })
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
