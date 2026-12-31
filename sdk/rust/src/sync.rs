//! Standalone two-way WPS file synchronization.
//!
//! This is the SDK's reusable sync engine. It keeps a local SQLite baseline of
//! last-synced content hashes and WPS revision fields, discovers changes with
//! complete paginated listings, and never treats a partial listing as remote
//! deletion. Only one-sided changes apply automatically; concurrent changes
//! follow the configured [`ConflictPolicy`].
//!
//! Properties:
//! * paths are relative to the local root and validated for Windows portability;
//! * dot-prefixed and excluded paths stay untouched on both sides;
//! * deletes can be disabled independently for local and remote sides;
//! * `copy` conflict handling preserves the local edit under a
//!   `name (conflict <timestamp>)` path, downloads/restores the cloud version
//!   as canonical, and uploads the conflict copy on the next planning round;
//! * `latest` picks the newer modification time (a tie favours the local file),
//!   `local` uploads the local version and `remote` downloads the cloud version;
//! * file/directory kind mismatches always preserve a local conflict copy.
//!
//! CloudSync's own desktop agent keeps its Files-On-Demand orchestration; this
//! module is the supported, self-contained sync API for SDK consumers.
//!
//! ```no_run
//! use std::sync::Arc;
//! use wps365_sdk::{Config, SyncOptions, SyncScope, Syncer, WpsClient};
//!
//! let config = Config::wps().with_cookie_env("WPS_COOKIE");
//! let client = Arc::new(WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?);
//! let mut syncer = Syncer::open(
//!     std::path::Path::new("./local-root"),
//!     std::path::Path::new("./state"),
//!     client,
//!     SyncScope::folder(12345, 0),
//!     SyncOptions::default(),
//! )?;
//! let report = syncer.sync_once()?;
//! println!("uploaded={} downloaded={} conflicts={}", report.uploaded, report.downloaded, report.conflicts);
//! # Ok::<(), anyhow::Error>(())
//! ```

use crate::client::{WpsClient, WpsFile};
use crate::model::{digest, valid_path, WORK};
use anyhow::{bail, ensure, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

mod remote_delete;
mod root_lease;
#[cfg(all(test, feature = "owned-wps-loopback-fixture"))]
mod baseline_tests;
#[cfg(all(test, feature = "owned-wps-loopback-fixture"))]
mod safety_tests;

const MAX_REMOTE_NODES: usize = 500_000;
const MAX_REMOTE_DEPTH: usize = 64;
const MAX_PLAN_ROUNDS: usize = 16;

/// How two concurrently changed files are reconciled.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConflictPolicy {
    /// Keep the cloud version canonical and upload the local edit as a
    /// conflict copy (default).
    #[default]
    Copy,
    /// The newer modification time wins; a tie favours the local file.
    Latest,
    /// Upload the local version over the cloud version.
    Local,
    /// Download the cloud version over the local version.
    Remote,
}

impl ConflictPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Latest => "latest",
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "copy" => Ok(Self::Copy),
            "latest" => Ok(Self::Latest),
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            other => bail!("conflict policy must be copy, latest, local, or remote (got {other:?})"),
        }
    }
}

impl std::str::FromStr for ConflictPolicy {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// Options for [`Syncer`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncOptions {
    /// Delete a local file when its cloud copy was deleted and the local file
    /// is unchanged since the last sync. Defaults to `true`.
    pub delete_local: bool,
    /// Delete a cloud file when its local copy was deleted and the cloud file
    /// is unchanged since the last sync. Defaults to `true`.
    pub delete_remote: bool,
    /// Conflict resolution for concurrent edits.
    pub conflict_policy: ConflictPolicy,
    /// Optional globset patterns relative to the sync root; matching paths
    /// (including matching directories and their descendants) are left alone.
    pub exclude: Vec<String>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self { delete_local: true, delete_remote: true, conflict_policy: ConflictPolicy::Copy, exclude: Vec::new() }
    }
}

impl SyncOptions {
    /// Keep deletions on both sides (both local and remote copies are kept).
    pub fn keep_deleted(mut self) -> Self {
        self.delete_local = false;
        self.delete_remote = false;
        self
    }
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
    pub fn with_excludes(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.exclude = patterns.into_iter().map(Into::into).collect();
        self
    }
}

/// A WPS synchronization root pinned by numeric ids.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncScope {
    pub group_id: i64,
    /// `0` synchronizes the whole space; otherwise the selected folder id.
    #[serde(default)]
    pub folder_id: i64,
}

impl SyncScope {
    /// Synchronize an entire WPS space (team, private, or personal).
    pub fn space(group_id: i64) -> Self {
        Self { group_id, folder_id: 0 }
    }
    /// Synchronize one folder inside a space.
    pub fn folder(group_id: i64, folder_id: i64) -> Self {
        Self { group_id, folder_id }
    }
}

/// Counts of completed work for one [`Syncer::sync_once`] call.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncReport {
    pub uploaded: usize,
    pub downloaded: usize,
    pub deleted_local: usize,
    pub deleted_remote: usize,
    pub directories_created: usize,
    /// Conflicts resolved or deferred this run (including preserved conflict copies).
    pub conflicts: usize,
}

impl SyncReport {
    pub fn changed(&self) -> bool {
        self.uploaded + self.downloaded + self.deleted_local + self.deleted_remote + self.directories_created + self.conflicts > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Baseline {
    kind: String,
    hash: String,
    size: u64,
    local_mtime: u64,
    group_id: i64,
    remote_id: i64,
    parent_id: i64,
    remote_name: String,
    fver: i64,
    remote_mtime: i64,
    remote_size: u64,
    fsha: String,
}

impl Baseline {
    fn from_parts(local: &LocalNode, remote: &RemoteNode) -> Self {
        Self {
            kind: remote.kind.clone(),
            hash: local.hash.clone(),
            size: local.size,
            local_mtime: local.modified,
            group_id: remote.group_id,
            remote_id: remote.id,
            parent_id: remote.parent_id,
            remote_name: remote.name.clone(),
            fver: remote.fver,
            remote_mtime: remote.mtime,
            remote_size: remote.size,
            fsha: remote.fsha.clone(),
        }
    }
    fn for_dir(remote: &RemoteNode) -> Self {
        Self {
            kind: "dir".into(),
            hash: String::new(),
            size: 0,
            local_mtime: 0,
            group_id: remote.group_id,
            remote_id: remote.id,
            parent_id: remote.parent_id,
            remote_name: remote.name.clone(),
            fver: remote.fver,
            remote_mtime: remote.mtime,
            remote_size: 0,
            fsha: String::new(),
        }
    }
    fn local_matches(&self, local: &LocalNode) -> bool {
        self.kind == local.kind && self.hash == local.hash && self.size == local.size
    }
    fn remote_matches(&self, remote: &RemoteNode) -> bool {
        self.kind == remote.kind
            && self.group_id == remote.group_id
            && self.remote_id == remote.id
            && self.fver == remote.fver
            && self.remote_mtime == remote.mtime
            && self.remote_size == remote.size
            && self.fsha == remote.fsha
    }
}

#[derive(Clone, Debug)]
struct LocalNode {
    kind: String,
    hash: String,
    size: u64,
    modified: u64,
}

#[derive(Clone, Debug)]
struct RemoteNode {
    group_id: i64,
    id: i64,
    parent_id: i64,
    kind: String,
    name: String,
    size: u64,
    mtime: i64,
    fver: i64,
    fsha: String,
}

impl RemoteNode {
    fn as_file(&self) -> WpsFile {
        WpsFile {
            id: self.id,
            groupid: self.group_id,
            parentid: self.parent_id,
            fname: self.name.clone(),
            fsize: self.size as i64,
            ftype: if self.kind == "dir" { "folder".into() } else { "file".into() },
            ctime: 0,
            mtime: self.mtime,
            fver: self.fver,
            fsha: self.fsha.clone(),
            deleted: false,
        }
    }
    fn mtime_nanos(&self) -> u64 {
        (self.mtime.max(0) as u64).saturating_mul(1_000_000_000)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Action {
    RememberDir { path: String },
    CreateRemoteDir { path: String },
    CreateLocalDir { path: String },
    Upload { path: String },
    Download { path: String },
    DeleteRemoteFile { path: String },
    DeleteRemoteDir { path: String },
    DeleteLocalFile { path: String },
    DeleteLocalDir { path: String },
}

impl Action {
    fn path(&self) -> &str {
        match self {
            Self::RememberDir { path }
            | Self::CreateRemoteDir { path }
            | Self::CreateLocalDir { path }
            | Self::Upload { path }
            | Self::Download { path }
            | Self::DeleteRemoteFile { path }
            | Self::DeleteRemoteDir { path }
            | Self::DeleteLocalFile { path }
            | Self::DeleteLocalDir { path } => path,
        }
    }
    fn phase(&self) -> u8 {
        match self {
            Self::RememberDir { .. } => 0,
            Self::CreateRemoteDir { .. } => 1,
            Self::CreateLocalDir { .. } => 2,
            Self::Upload { .. } => 3,
            Self::Download { .. } => 4,
            Self::DeleteRemoteFile { .. } => 5,
            Self::DeleteRemoteDir { .. } => 6,
            Self::DeleteLocalFile { .. } => 7,
            Self::DeleteLocalDir { .. } => 8,
        }
    }
    fn depth(&self) -> usize {
        self.path().matches('/').count()
    }
    fn sort_key(&self) -> (u8, Reverse<usize>) {
        let depth = self.depth();
        let order = if self.phase() >= 5 { depth } else { usize::MAX - depth };
        (self.phase(), Reverse(order))
    }
}

#[derive(Default)]
struct Plan {
    actions: Vec<Action>,
    /// Baseline-only paths, subject to scan coverage and a successful pass.
    absent: Vec<String>,
    /// Old key and witnessed pair at its new spelling. Never deletion evidence.
    rekeys: Vec<(String, Baseline)>,
    /// Folded groups with stale rows that can block a new restore intent.
    stale_aliases: BTreeSet<String>,
    /// Local paths to rename to a conflict-copy path before the next round.
    renames: Vec<(String, String)>,
    conflicts: usize,
}

/// A standalone, baseline-backed two-way sync engine for one WPS space/folder.
pub struct Syncer {
    root: PathBuf,
    state: PathBuf,
    work: PathBuf,
    client: Arc<WpsClient>,
    scope: SyncScope,
    options: SyncOptions,
    globs: GlobSet,
    db: Connection,
    _state_lock: fs::File,
    root_lease: root_lease::RootLease,
    baseline: BTreeMap<String, Baseline>,
    /// Paths whose local side was renamed to a conflict copy and which must be
    /// restored from the cloud on the next planning round.
    pending_restore: BTreeSet<String>,
}

impl Syncer {
    /// Open or create sync state for `root`.
    ///
    /// `state` must be outside `root`; it holds the SQLite baseline and
    /// temporary download/upload work files. The WPS scope is validated against
    /// the signed-in account so a wrong or inaccessible folder fails before any
    /// local action.
    pub fn open(root: &Path, state: &Path, client: Arc<WpsClient>, scope: SyncScope, options: SyncOptions) -> Result<Self> {
        // The automatic planner cannot qualify an externally introduced
        // object's codec or a namespace move across a transform-rule boundary.
        // Explicit per-object APIs remain available to caller-qualified paths.
        // Reject only the new active rules before any state/root I/O or
        // account request by Syncer; legacy global transforms are unchanged.
        ensure!(client.transform_policy().is_none(),
            "WPS SDK automatic Syncer requires verified remote codec provenance for per-path transform rules");
        ensure!(scope.group_id > 0 && scope.folder_id >= 0, "invalid WPS sync scope");
        if !root.try_exists()? {
            ensure!(!state.join("wps-sdk-sync.db").try_exists()?,
                    "WPS SDK local root identity unavailable; restore the original local directory");
            fs::create_dir_all(root).context("create WPS sync root")?;
        }
        let root = root.canonicalize().context("open WPS sync root")?;
        let root_lease = root_lease::RootLease::open(&root)?;
        fs::create_dir_all(state).context("create WPS sync state directory")?;
        let state = state.canonicalize()?;
        ensure!(!state.starts_with(&root), "WPS sync state must be outside the synchronized root");
        // A second writer could otherwise apply a plan from before the
        // durable delete intent, or overwrite its protected baseline.
        let state_lock = fs::OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).open(state.join("wps-sdk-sync.lock"))?;
        state_lock.try_lock().context("WPS SDK sync state is already in use")?;
        let work = state.join("work");
        fs::create_dir_all(&work)?;

        // Validate that the selected space/folder is accessible to this account.
        let spaces = client.list_spaces().context("list WPS spaces for sync")?;
        ensure!(spaces.iter().any(|space| space.group_id == scope.group_id), "WPS space {} is not accessible", scope.group_id);
        if scope.folder_id != 0 {
            let folder = client.resolve_folder(scope.group_id, scope.folder_id).context("resolve WPS sync folder")?;
            ensure!(folder.group_id == scope.group_id, "WPS sync folder belongs to a different group");
        }

        let mut builder = GlobSetBuilder::new();
        for pattern in &options.exclude {
            builder.add(Glob::new(pattern).with_context(|| format!("invalid sync exclude pattern {pattern:?}"))?);
        }
        let globs = builder.build().context("compile sync exclude patterns")?;

        let db = Connection::open(state.join("wps-sdk-sync.db")).context("open WPS SDK sync state")?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS sync_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS sync_base(path TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS sync_pending(path TEXT PRIMARY KEY) WITHOUT ROWID;",
        )?;
        let binding = digest(&serde_json::to_vec(&serde_json::json!({
            "scope": "wps-sdk",
            "group_id": scope.group_id,
            "folder_id": scope.folder_id,
        }))?);
        let previous: Option<String> = db.query_row("SELECT value FROM sync_meta WHERE key='binding'", [], |row| row.get(0)).optional()?;
        if let Some(previous) = previous {
            ensure!(
                previous == binding,
                "WPS sync state belongs to a different space or folder; use a new state directory or the original scope"
            );
        } else {
            db.execute("INSERT INTO sync_meta VALUES('binding', ?1)", [&binding])?;
        }
        let mut baseline = BTreeMap::new();
        {
            let mut query = db.prepare("SELECT path, data FROM sync_base ORDER BY path")?;
            let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
            for row in rows {
                let (path, data) = row?;
                let item: Baseline = serde_json::from_str(&data).with_context(|| format!("decode WPS SDK baseline {path}"))?;
                baseline.insert(path, item);
            }
        }
        let mut pending_restore = BTreeSet::new();
        {
            let mut query = db.prepare("SELECT path FROM sync_pending")?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                pending_restore.insert(row?);
            }
        }
        root_lease.bind(&db, &root, &baseline)?;
        Ok(Self { root_lease, _state_lock: state_lock, root, state, work, client, scope, options, globs, db, baseline, pending_restore })
    }

    /// The local sync root (canonical absolute path).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The state directory (canonical absolute path).
    pub fn state_dir(&self) -> &Path {
        &self.state
    }

    /// Number of baseline rows currently tracked.
    pub fn baseline_len(&self) -> Result<usize> {
        Ok(self.db.query_row("SELECT COUNT(*) FROM sync_base", [], |row| row.get::<_, i64>(0))? as usize)
    }

    /// Run one complete reconciliation pass.
    ///
    /// Applies directory/upload/download/delete actions in dependency order and
    /// updates the baseline as each action commits. A failed action returns an
    /// error; actions already committed remain baselined and the next call
    /// resumes from the new state. Conflict copies are handled over successive
    /// planning rounds within this same call.
    pub fn sync_once(&mut self) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        // A conflict-copy round must not release a spelling held earlier in this pass.
        let mut case_aliases = BTreeSet::new();
        for _ in 0..MAX_PLAN_ROUNDS {
            self.root_lease.verify(&self.root)?;
            let (local, skipped) = self.scan_local()?;
            let remote = self.scan_remote()?;
            self.root_lease.verify(&self.root)?;
            let pending = self.reconcile_delete(&local, &remote, &mut case_aliases)?;
            let mut plan = plan_actions(&local, &remote, &self.baseline, &self.options, &self.pending_restore, &mut case_aliases)?;
            if let Some(path) = &pending { remote_delete::hold(&mut plan, path); }
            report.conflicts += plan.conflicts;
            let covered = |path: &str| self.can_retire(path) && !prefixes(path).any(|p| skipped.contains(p));
            // A new durable restore would hold its own stale aliases even on
            // restart. Defer the rename if we can't retire those rows first.
            let mut blocked = BTreeSet::new();
            plan.absent.retain(|path| {
                let eligible = pending.is_none() && covered(path);
                if !eligible && !plan.renames.is_empty() && plan.stale_aliases.contains(&path.to_lowercase()) {
                    blocked.insert(path.to_lowercase());
                }
                eligible
            });
            plan.renames.retain(|(from, to)| !overlaps_any(&blocked, &from.to_lowercase())
                && !plan.stale_aliases.contains(&to.to_lowercase()));
            if !plan.renames.is_empty() {
                // Only the aliases overlapping a new restore need this checkpoint.
                if pending.is_none() && !plan.stale_aliases.is_empty() {
                    let restores = plan.renames.iter().map(|(from, _)| from.to_lowercase()).collect();
                    plan.absent.retain(|path| {
                        let key = path.to_lowercase();
                        plan.stale_aliases.contains(&key) && overlaps_any(&restores, &key)
                    });
                    self.retire_absent(plan.absent, Vec::new())?;
                }
                for (from, to) in &plan.renames {
                    self.rename_local_to_conflict(from, to)?;
                }
                continue;
            }
            plan.rekeys.retain(|(old, row)| {
                let eligible = covered(old) && covered(&row.remote_name);
                if !eligible { report.conflicts += 1; }
                eligible
            });
            self.apply_actions(plan.actions, &local, &remote, &mut report)?;
            ensure!(pending.is_none(), "WPS SDK deletion unresolved; no delete was resubmitted");
            self.retire_absent(plan.absent, plan.rekeys)?;
            return Ok(report);
        }
        bail!("WPS sync conflict handling did not converge after {MAX_PLAN_ROUNDS} rounds")
    }

    fn abs(&self, relative: &str) -> PathBuf {
        relative.split('/').fold(self.root.clone(), |path, part| path.join(part))
    }

    fn save_baseline(&mut self, path: &str, value: &Baseline) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO sync_base(path, data) VALUES(?1, ?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",
            params![path, serde_json::to_string(value)?],
        )?;
        // Once a canonical copy is committed it must no longer be treated
        // as a conflict awaiting restoration, including on a directory.
        if self.pending_restore.contains(path) {
            ensure!(tx.execute("DELETE FROM sync_pending WHERE path=?1", [path])? == 1,
                    "missing WPS SDK conflict restore record");
        }
        tx.commit()?;
        self.pending_restore.remove(path);
        self.baseline.insert(path.to_owned(), value.clone());
        Ok(())
    }

    fn remove_baseline(&mut self, path: &str) -> Result<()> {
        self.db.execute("DELETE FROM sync_base WHERE path=?1", [path])?;
        self.baseline.remove(path);
        Ok(())
    }

    fn can_retire(&self, path: &str) -> bool {
        valid_path(path) && !path.split('/').any(|part| part.starts_with('.'))
            && !prefixes(path).any(|p| self.globs.is_match(p))
            && !self.pending_restore.iter().any(|p| remote_delete::overlaps_case(p, path))
    }

    fn retire_absent(&mut self, paths: Vec<String>, rekeys: Vec<(String, Baseline)>) -> Result<()> {
        if paths.is_empty() && rekeys.is_empty() {
            return Ok(());
        }
        self.root_lease.verify(&self.root)?;
        let tx = self.db.transaction()?;
        {
            let mut delete = tx.prepare("DELETE FROM sync_base WHERE path=?1")?;
            for path in &paths {
                delete.execute([path])?;
            }
            let mut rekey = tx.prepare("UPDATE sync_base SET path=?2, data=?3 WHERE path=?1")?;
            for (old, row) in &rekeys {
                ensure!(rekey.execute(params![old, row.remote_name, serde_json::to_string(row)?])? == 1,
                        "missing WPS SDK alias baseline: {old}");
            }
        }
        tx.commit()?;
        for path in paths {
            self.baseline.remove(&path);
        }
        for (old, row) in rekeys {
            self.baseline.remove(&old);
            self.baseline.insert(row.remote_name.clone(), row);
        }
        Ok(())
    }

    fn remove_baseline_tree(&mut self, path: &str) -> Result<()> {
        // Under SQLite's default binary ordering, '0' immediately follows '/'.
        // This range matches literal descendants, including names with % or _.
        let prefix = format!("{path}/");
        // An empty directory does not prove its filtered children absent.
        if !self.can_retire(path) {
            return Ok(());
        }
        if self.baseline.range(prefix.clone()..).take_while(|(p, _)| p.starts_with(&prefix)).any(|(p, _)| !self.can_retire(p)) {
            return self.remove_baseline(path);
        }
        self.db.execute(
            "DELETE FROM sync_base WHERE path=?1 OR (path>=?2 AND path<?3)",
            params![path, prefix, format!("{path}0")],
        )?;
        self.baseline.retain(|key, _| key != path && !key.starts_with(&prefix));
        Ok(())
    }

    fn mark_pending(&mut self, path: &str) -> Result<()> {
        if !self.pending_restore.contains(path) {
            self.db.execute("INSERT OR IGNORE INTO sync_pending(path) VALUES(?1)", [path])?;
            self.pending_restore.insert(path.to_owned());
        }
        Ok(())
    }

    fn rename_local_to_conflict(&mut self, from: &str, to: &str) -> Result<()> {
        let source = self.abs(from);
        let target = self.abs(to);
        ensure!(source.exists(), "conflict source is missing locally: {from}");
        ensure!(!target.exists(), "conflict copy destination already exists: {to}");
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Never leave an un-restorable path behind: durably mark it before the
        // rename so a crash between the two steps still restores the cloud copy
        // on the next run instead of treating it as a local deletion.
        self.mark_pending(from)?;
        fs::rename(&source, &target).with_context(|| format!("preserve local conflict copy {from} -> {to}"))?;
        Ok(())
    }

    fn scan_local(&self) -> Result<(BTreeMap<String, LocalNode>, BTreeSet<String>)> {
        let mut out = BTreeMap::new();
        let mut skipped = BTreeSet::new();
        let root = self.root.clone();
        let walk_root = root.clone();
        let globs = &self.globs;
        let walker = WalkDir::new(&root).follow_links(false).into_iter().filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Ok(relative) = entry.path().strip_prefix(&walk_root) else { return false };
            let relative = relative.to_string_lossy().replace('\\', "/");
            if relative == WORK || relative.split('/').any(|part| part.starts_with('.')) {
                return false;
            }
            !globs.is_match(&relative)
        });
        for entry in walker {
            let entry = entry.context("walk local WPS sync root")?;
            let relative = entry.path().strip_prefix(&root).context("local path escaped WPS sync root")?.to_string_lossy().replace('\\', "/");
            if relative.is_empty() {
                continue;
            }
            ensure!(valid_path(&relative), "local path is not portable to WPS: {relative}");
            let metadata = entry.metadata().with_context(|| format!("read metadata for {relative}"))?;
            if entry.file_type().is_dir() {
                out.insert(relative, LocalNode { kind: "dir".into(), hash: String::new(), size: 0, modified: 0 });
            } else if entry.file_type().is_file() {
                let file = fs::File::open(entry.path()).with_context(|| format!("open local file {relative}"))?;
                let mut file = cloudsync_transfer_io::file::Reader::new(&file, 0)?;
                let mut hasher = blake3::Hasher::new();
                let mut buffer = vec![0u8; 1024 * 1024];
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    hasher.update(&buffer[..count]);
                }
                let modified = metadata.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map(|time| time.as_nanos() as u64).unwrap_or(0);
                out.insert(relative, LocalNode { kind: "file".into(), hash: hasher.finalize().to_hex().to_string(), size: metadata.len(), modified });
            } else {
                // A symlink or special file is not evidence of absence.
                skipped.insert(relative);
            }
        }
        Ok((out, skipped))
    }

    fn scan_remote(&self) -> Result<BTreeMap<String, RemoteNode>> {
        let mut out = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut names = BTreeMap::new();
        let mut stack: Vec<(String, i64, usize)> = vec![(String::new(), self.scope.folder_id, 1)];
        while let Some((prefix, parent_id, depth)) = stack.pop() {
            ensure!(depth <= MAX_REMOTE_DEPTH, "WPS folder nesting exceeds {MAX_REMOTE_DEPTH} levels under {prefix:?}");
            let listing = self.client.observe_directory_readonly(self.scope.group_id, parent_id).with_context(|| {
                if prefix.is_empty() {
                    format!("list WPS folder {}", self.scope.folder_id)
                } else {
                    format!("list WPS folder {prefix}")
                }
            })?;
            let mut child_dirs = Vec::new();
            for child in listing.files {
                ensure!(child.id != self.scope.folder_id && ids.insert(child.id), "WPS returned a duplicate or cyclic entry");
                ensure!(ids.len() <= MAX_REMOTE_NODES, "WPS sync listing exceeds node limit");
                ensure!(!child.fname.contains('/') && !child.fname.is_empty(), "WPS returned an invalid directory entry under {prefix:?}");
                let path = if prefix.is_empty() { child.fname.clone() } else { format!("{prefix}/{}", child.fname) };
                ensure!(valid_path(&path), "WPS entry sanitized to an unsupported local path: {path}");
                let excluded = path.split('/').any(|part| part.starts_with('.')) || self.globs.is_match(&path);
                if let Some(previous_excluded) = names.insert(path.to_lowercase(), excluded) {
                    // Only distinct, visible spellings can both reach the planner.
                    ensure!(!excluded && !previous_excluded && !out.contains_key(&path), "ambiguous WPS sync path: {path}");
                }
                if excluded {
                    continue;
                }
                ensure!(out.len() < MAX_REMOTE_NODES, "WPS folder contains more than {MAX_REMOTE_NODES} synchronized entries");
                let node = RemoteNode {
                    group_id: if child.groupid != 0 { child.groupid } else { self.scope.group_id },
                    id: child.id,
                    parent_id,
                    kind: if child.is_folder() { "dir".into() } else { "file".into() },
                    name: path.clone(),
                    size: child.fsize.max(0) as u64,
                    mtime: child.mtime,
                    fver: child.fver,
                    fsha: child.fsha.clone(),
                };
                if node.kind == "dir" {
                    child_dirs.push((path.clone(), child.id, depth + 1));
                }
                out.insert(path, node);
            }
            for item in child_dirs.into_iter().rev() {
                stack.push(item);
            }
        }
        Ok(out)
    }

    fn remote_parent_id(&self, path: &str, remote: &BTreeMap<String, RemoteNode>, created: &BTreeMap<String, (i64, i64)>) -> Result<(i64, i64)> {
        let parent = path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("");
        if parent.is_empty() {
            return Ok((self.scope.group_id, self.scope.folder_id));
        }
        if let Some((group_id, folder_id)) = created.get(parent) {
            return Ok((*group_id, *folder_id));
        }
        if let Some(node) = remote.get(parent) {
            ensure!(node.kind == "dir", "WPS parent is not a directory: {parent}");
            return Ok((node.group_id, node.id));
        }
        if let Some(base) = self.baseline.get(parent) {
            ensure!(base.kind == "dir", "WPS parent is not a directory: {parent}");
            return Ok((base.group_id, base.remote_id));
        }
        bail!("WPS parent directory has no identity yet: {parent} (for {path})")
    }

    // Snapshot only planned uploads. The client verifies the held stage against
    // both digests before sending it (or transforming its plaintext).
    fn stage_upload(&self, path: &str, expected: &LocalNode) -> Result<Option<(crate::transform::PrivateStage, String)>> {
        use sha1::{Digest, Sha1};
        use std::io::Write;

        let source = self.abs(path);
        let metadata = match fs::symlink_metadata(&source) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if !metadata.is_file() || metadata.len() != expected.size || source.canonicalize()? != source {
            return Ok(None);
        }
        let file = fs::File::open(source)?;
        let mut input = cloudsync_transfer_io::file::Reader::new(&file, 0)?.take(expected.size.saturating_add(1));
        let stage = crate::transform::PrivateStage::new_in(&self.work)?;
        let mut output = stage.writer()?;
        let mut hash = blake3::Hasher::new();
        let mut sha1 = Sha1::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
            sha1.update(&buffer[..count]);
            output.write_all(&buffer[..count])?;
        }
        drop(output);
        if stage.file().metadata()?.len() != expected.size || hash.finalize().to_hex().as_str() != expected.hash {
            return Ok(None);
        }
        Ok(Some((stage, format!("{:x}", sha1.finalize()))))
    }

    fn apply_actions(
        &mut self,
        mut actions: Vec<Action>,
        local: &BTreeMap<String, LocalNode>,
        remote: &BTreeMap<String, RemoteNode>,
        report: &mut SyncReport,
    ) -> Result<()> {
        actions.sort_by_key(Action::sort_key);
        let mut created_dirs: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for action in actions {
            self.root_lease.verify(&self.root)?;
            match action {
                Action::RememberDir { path } => {
                    let node = remote.get(&path).with_context(|| format!("remote directory disappeared before baseline update: {path}"))?;
                    self.save_baseline(&path, &Baseline::for_dir(node))?;
                }
                Action::CreateRemoteDir { path } => {
                    let (group_id, parent_id) = self.remote_parent_id(&path, remote, &created_dirs)?;
                    let name = path.rsplit('/').next().unwrap_or(&path);
                    let created = self.client.create_folder(group_id, parent_id, name).with_context(|| format!("create WPS folder {path}"))?;
                    let node = RemoteNode {
                        group_id: if created.groupid != 0 { created.groupid } else { group_id },
                        id: created.id,
                        parent_id,
                        kind: "dir".into(),
                        name: path.clone(),
                        size: 0,
                        mtime: created.mtime,
                        fver: created.fver,
                        fsha: String::new(),
                    };
                    ensure!(node.id != 0, "WPS did not return an id for created folder {path}");
                    created_dirs.insert(path.clone(), (node.group_id, node.id));
                    self.save_baseline(&path, &Baseline::for_dir(&node))?;
                    report.directories_created += 1;
                }
                Action::CreateLocalDir { path } => {
                    let node = remote.get(&path).with_context(|| format!("remote directory disappeared before local creation: {path}"))?;
                    fs::create_dir_all(self.abs(&path)).with_context(|| format!("create local directory {path}"))?;
                    self.save_baseline(&path, &Baseline::for_dir(node))?;
                    report.directories_created += 1;
                }
                Action::Upload { path } => {
                    let local_node = local.get(&path).with_context(|| format!("local file disappeared before upload: {path}"))?;
                    ensure!(local_node.kind == "file", "only regular files can be uploaded: {path}");
                    let Some((stage, sha1)) = self.stage_upload(&path, local_node).with_context(|| format!("stage upload {path}"))? else {
                        report.conflicts += 1;
                        continue;
                    };
                    let (group_id, parent_id) = self.remote_parent_id(&path, remote, &created_dirs)?;
                    let name = path.rsplit('/').next().unwrap_or(&path);
                    let existing = remote.get(&path).map(RemoteNode::as_file);
                    let outcome = self.client.upload_ordinary_held_stage_observed_mode(
                        group_id, parent_id, Some(&path), name, &stage, local_node.size, &local_node.hash, &sha1, existing.as_ref(), None, false,
                    ).with_context(|| format!("upload {path} to WPS"))?;
                    let stored_size = outcome.stored_size;
                    let stored_sha1 = outcome.stored_sha1;
                    let committed = match outcome.file {
                        Some(file) => file,
                        None => self.client.list_children(group_id, parent_id).with_context(|| format!("list WPS parent of {path} after upload"))?.into_iter().find(|file| !file.is_folder() && file.fname == name && file.fsize == stored_size as i64).with_context(|| format!("WPS upload of {path} committed but was not confirmed by the parent listing"))?,
                    };
                    // Remote listings/baselines describe the stored object
                    // (compressed and/or encrypted when transforms are on);
                    // the baseline's local hash/size stay plaintext.
                    let remote_size = if committed.fsize > 0 { committed.fsize as u64 } else { stored_size };
                    let remote_sha1 = if committed.fsha.is_empty() { stored_sha1 } else { committed.fsha.clone() };
                    let node = RemoteNode {
                        group_id: if committed.groupid != 0 { committed.groupid } else { group_id },
                        id: committed.id,
                        parent_id,
                        kind: "file".into(),
                        name: path.clone(),
                        size: remote_size,
                        mtime: committed.mtime,
                        fver: committed.fver,
                        fsha: remote_sha1,
                    };
                    // The remote hash is SHA-1; the baseline stores the local
                    // BLAKE3 of the exact bytes that were uploaded.
                    self.save_baseline(&path, &Baseline::from_parts(local_node, &node))?;
                    report.uploaded += 1;
                }
                Action::Download { path } => {
                    let node = remote.get(&path).with_context(|| format!("remote file disappeared before download: {path}"))?;
                    ensure!(node.kind == "file", "only regular files can be downloaded: {path}");
                    let download = self.client.download_to_for_path(node.group_id, node.id, &path, &self.work).with_context(|| format!("download {path} from WPS"))?;
                    ensure!(download.stored_size == node.size, "WPS download size mismatch for {path}: expected {}, got {}", node.size, download.stored_size);
                    if !node.fsha.is_empty() {
                        ensure!(download.stored_sha1.eq_ignore_ascii_case(&node.fsha), "WPS download SHA-1 mismatch for {path}");
                    }
                    self.root_lease.verify(&self.root)?;
                    let destination = self.abs(&path);
                    let parent = destination.parent().context("missing download parent")?;
                    // Parent creation is an earlier phase; don't recreate a
                    // directory removed during the transfer or follow a new link.
                    if !parent.try_exists()? || parent.canonicalize()? != parent || !parent.is_dir() {
                        report.conflicts += 1;
                        continue;
                    }
                    let target = tempfile::Builder::new().prefix(".wps-sdk-download-").suffix(".tmp")
                        .make_in(parent, |path| fs::File::create_new(path))?;
                    let mut source = cloudsync_transfer_io::file::input(download.file.as_file())?;
                    std::io::copy(&mut source, &mut cloudsync_transfer_io::file::Writer::new(target.as_file(), 0)?).with_context(|| format!("stage downloaded file {path}"))?;
                    target.as_file().sync_all().with_context(|| format!("sync downloaded file {path}"))?;
                    let expected = local.get(&path);
                    if !local_unchanged(&destination, expected)? {
                        report.conflicts += 1;
                        continue;
                    }
                    // Replace without an unlink gap. For a new file, tempfile uses
                    // no-replace publication (hard-link fallback on Unix); never
                    // fall back to a clobbering rename if that isn't supported.
                    let published = if expected.is_some() {
                        target.persist(&destination)
                    } else {
                        target.persist_noclobber(&destination)
                    };
                    let file = match published {
                        Ok(file) => file,
                        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                            report.conflicts += 1;
                            continue;
                        }
                        Err(e) => return Err(e.error).with_context(|| format!("publish downloaded file {path}")),
                    };
                    let modified = file.metadata()?.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map(|time| time.as_nanos() as u64).unwrap_or(0);
                    let local_node = LocalNode { kind: "file".into(), hash: download.hash.clone(), size: download.size, modified };
                    self.save_baseline(&path, &Baseline::from_parts(&local_node, node))?;
                    report.downloaded += 1;
                }
                Action::DeleteRemoteFile { path } | Action::DeleteRemoteDir { path } => {
                    let node = remote.get(&path).context("missing WPS SDK deletion target")?;
                    self.delete_remote_once(&path, node)?;
                    report.deleted_remote += 1;
                }
                Action::DeleteLocalFile { path } => {
                    let destination = self.abs(&path);
                    let expected = local.get(&path).context("missing scanned local deletion target")?;
                    if !local_unchanged(&destination, Some(expected))? {
                        report.conflicts += 1;
                        continue;
                    }
                    match fs::remove_file(&destination) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            report.conflicts += 1;
                            continue;
                        }
                        Err(error) => return Err(error).with_context(|| format!("delete local file {path}")),
                    }
                    self.remove_baseline(&path)?;
                    report.deleted_local += 1;
                }
                Action::DeleteLocalDir { path } => {
                    let destination = self.abs(&path);
                    if destination.exists() {
                        match fs::remove_dir(&destination) {
                            Ok(()) => {
                                self.remove_baseline_tree(&path)?;
                                report.deleted_local += 1;
                            }
                            Err(error) => {
                                // A directory that still has local content is
                                // kept; its baseline survives so the next pass
                                // can re-evaluate it.
                                if fs::read_dir(&destination).map(|mut items| items.next().is_some()).unwrap_or(false) {
                                    let _ = error;
                                } else {
                                    return Err(error).with_context(|| format!("delete local directory {path}"));
                                }
                            }
                        }
                    } else {
                        self.remove_baseline_tree(&path)?;
                    }
                }
            }
        }
        Ok(())
    }
}

// The scan predates the remote walk and all transfers. Re-read even a
// same-size file, and don't follow a replacement symlink to its target.
fn local_unchanged(path: &Path, expected: Option<&LocalNode>) -> Result<bool> {
    let check = || -> std::io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        let Some(expected) = expected else { return Ok(false) };
        if expected.kind != "file" || !meta.is_file() || meta.len() != expected.size || path.canonicalize()? != path {
            return Ok(false);
        }
        let file = fs::File::open(path)?;
        let mut hash = blake3::Hasher::new();
        hash.update_reader(cloudsync_transfer_io::file::Reader::new(&file, 0)?.take(expected.size.saturating_add(1)))?;
        let current = fs::symlink_metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = file.metadata()?;
            if held.dev() != current.dev() || held.ino() != current.ino() {
                return Ok(false);
            }
        }
        Ok(current.is_file() && current.len() == expected.size && current.modified().ok() == meta.modified().ok()
            && hash.finalize().to_hex().as_str() == expected.hash)
    };
    match check() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(expected.is_none()),
        result => result.with_context(|| format!("recheck local file {}", path.display())),
    }
}

fn conflict_copy_path(path: &str, local: &BTreeMap<String, LocalNode>, remote: &BTreeMap<String, RemoteNode>) -> Result<String> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|time| time.as_secs()).unwrap_or(0);
    let (directory, name) = match path.rsplit_once('/') {
        Some((directory, name)) => (format!("{directory}/"), name),
        None => (String::new(), path),
    };
    let (stem, extension) = match name.rfind('.') {
        Some(index) if index > 0 => (&name[..index], &name[index..]),
        _ => (name, ""),
    };
    for attempt in 0..1000u32 {
        let suffix = if attempt == 0 { format!(" (conflict {stamp})") } else { format!(" (conflict {stamp}-{attempt})") };
        let candidate = format!("{directory}{stem}{suffix}{extension}");
        if valid_path(&candidate) && !local.contains_key(&candidate) && !remote.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("unable to allocate a conflict copy path for {path}")
}

fn has_local_descendant(path: &str, local: &BTreeMap<String, LocalNode>, baseline: &BTreeMap<String, Baseline>, stale: &BTreeSet<String>) -> bool {
    let prefix = format!("{path}/");
    local.range(prefix.clone()..).take_while(|(key, _)| key.starts_with(&prefix)).any(|(key, node)| match baseline.get(key) {
        None => true,
        Some(_) if !stale.is_empty() && stale.contains(&key.to_lowercase()) => true,
        Some(base) => node.kind == "file" && (!base.local_matches(node) || base.kind != "file"),
    })
}

fn has_remote_descendant(path: &str, remote: &BTreeMap<String, RemoteNode>, baseline: &BTreeMap<String, Baseline>, stale: &BTreeSet<String>) -> bool {
    let prefix = format!("{path}/");
    remote.range(prefix.clone()..).take_while(|(key, _)| key.starts_with(&prefix)).any(|(key, node)| match baseline.get(key) {
        None => true,
        Some(_) if !stale.is_empty() && stale.contains(&key.to_lowercase()) => true,
        Some(base) => node.kind == "file" && !base.remote_matches(node),
    })
}

fn prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(i, _)| &path[..i]).chain(std::iter::once(path))
}

// Both the set and the query use lowercase full paths.
fn overlaps_any(paths: &BTreeSet<String>, path: &str) -> bool {
    !paths.is_empty() && (prefixes(path).any(|p| paths.contains(p))
        || paths.range(format!("{path}/")..format!("{path}0")).next().is_some())
}

fn case_groups<'a>(keys: &BTreeSet<&'a String>) -> BTreeMap<String, Vec<&'a String>> {
    let mut spellings = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for &path in keys {
        if let Some(previous) = spellings.insert(path.to_lowercase(), path) {
            groups.entry(path.to_lowercase()).or_insert_with(|| vec![previous]).push(path);
        }
    }
    groups
}

fn plan_actions(
    local: &BTreeMap<String, LocalNode>,
    remote: &BTreeMap<String, RemoteNode>,
    baseline: &BTreeMap<String, Baseline>,
    options: &SyncOptions,
    pending_restore: &BTreeSet<String>,
    case_aliases: &mut BTreeSet<String>,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut keys: BTreeSet<&String> = local.keys().chain(remote.keys()).chain(baseline.keys()).collect();
    // Exact keys alone turn a case-only rename into a transfer followed by
    // deletion of the same object on a case-insensitive filesystem.
    let prior = case_aliases.len();
    let mut held: BTreeSet<_> = case_aliases.iter().map(|p| p.to_lowercase()).collect();
    let restores = pending_restore.iter().map(|p| p.to_lowercase()).collect();
    for (folded, group) in case_groups(&keys) {
        let mut live = group.iter().copied().filter(|p| local.contains_key(*p) || remote.contains_key(*p));
        let path = live.next();
        if live.next().is_some() || held.contains(&folded) || overlaps_any(&restores, &folded) {
            held.insert(folded);
            case_aliases.extend(group.into_iter().cloned());
            continue;
        }
        // Folded parents sort before children. Never adopt through a held
        // ancestor, or use an old spelling as a one-sided baseline.
        if prefixes(&folded).any(|p| held.contains(p)) {
            continue;
        }
        plan.stale_aliases.insert(folded);
        let Some(path) = path else { continue };
        // Exactly one stale row, no competing exact key. remote_matches
        // includes group and file identity as well as the version fields.
        if group.len() != 2 || baseline.contains_key(path) { continue; }
        let old = if group[0] == path { group[1] } else { group[0] };
        if let (Some(l), Some(r)) = (local.get(path), remote.get(path)) {
            let base = &baseline[old];
            if l.kind == "file" && base.local_matches(l) && base.remote_matches(r) {
                plan.rekeys.push((old.clone(), Baseline::from_parts(l, r)));
                keys.remove(path);
                keys.remove(old);
            }
        }
    }
    plan.conflicts += case_aliases.len() - prior;
    for path in keys {
        if !held.is_empty() && prefixes(&path.to_lowercase()).any(|p| held.contains(p)) {
            continue;
        }
        let local_node = local.get(path);
        let remote_node = remote.get(path);
        // A previous action may have committed the new key before retirement
        // failed. Even then, don't propagate a deletion while aliases remain.
        let base = baseline.get(path).filter(|_| (local_node.is_some() && remote_node.is_some())
            || plan.stale_aliases.is_empty() || !plan.stale_aliases.contains(&path.to_lowercase()));
        match (local_node, remote_node) {
            (Some(local_node), Some(remote_node)) => {
                if local_node.kind != remote_node.kind {
                    // A file/directory mismatch can never be merged; preserve the
                    // local item as a conflict copy and restore the cloud side.
                    plan.conflicts += 1;
                    let conflict = conflict_copy_path(path, local, remote)?;
                    plan.renames.push((path.clone(), conflict));
                    continue;
                }
                if local_node.kind == "dir" {
                    if base.is_none() {
                        plan.actions.push(Action::RememberDir { path: path.clone() });
                    }
                    continue;
                }
                let local_changed = match base {
                    Some(base) => !base.local_matches(local_node),
                    None => true,
                };
                let remote_changed = match base {
                    Some(base) => !base.remote_matches(remote_node),
                    None => true,
                };
                match (local_changed, remote_changed) {
                    (false, false) => {}
                    (true, false) => plan.actions.push(Action::Upload { path: path.clone() }),
                    (false, true) => plan.actions.push(Action::Download { path: path.clone() }),
                    (true, true) => {
                        plan.conflicts += 1;
                        match options.conflict_policy {
                            ConflictPolicy::Local => plan.actions.push(Action::Upload { path: path.clone() }),
                            ConflictPolicy::Remote => plan.actions.push(Action::Download { path: path.clone() }),
                            ConflictPolicy::Latest => {
                                if local_node.modified >= remote_node.mtime_nanos() {
                                    plan.actions.push(Action::Upload { path: path.clone() });
                                } else {
                                    plan.actions.push(Action::Download { path: path.clone() });
                                }
                            }
                            ConflictPolicy::Copy => {
                                let conflict = conflict_copy_path(path, local, remote)?;
                                plan.renames.push((path.clone(), conflict));
                            }
                        }
                    }
                }
            }
            (Some(local_node), None) => match base {
                None => {
                    if local_node.kind == "dir" {
                        plan.actions.push(Action::CreateRemoteDir { path: path.clone() });
                    } else {
                        plan.actions.push(Action::Upload { path: path.clone() });
                    }
                }
                Some(base) => {
                    if local_node.kind == "dir" {
                        if has_local_descendant(path, local, baseline, &plan.stale_aliases) {
                            // New or changed local content under a cloud-deleted
                            // directory resurrects the directory.
                            plan.actions.push(Action::CreateRemoteDir { path: path.clone() });
                        } else if options.delete_local {
                            plan.actions.push(Action::DeleteLocalDir { path: path.clone() });
                        }
                    } else if base.local_matches(local_node) && base.kind == "file" {
                        if options.delete_local {
                            plan.actions.push(Action::DeleteLocalFile { path: path.clone() });
                        }
                    } else {
                        // Local edit vs cloud deletion: keep the local edit by
                        // uploading it again instead of losing it.
                        plan.conflicts += 1;
                        plan.actions.push(Action::Upload { path: path.clone() });
                    }
                }
            },
            (None, Some(remote_node)) => match base {
                None => {
                    if remote_node.kind == "dir" {
                        plan.actions.push(Action::CreateLocalDir { path: path.clone() });
                    } else {
                        plan.actions.push(Action::Download { path: path.clone() });
                    }
                }
                Some(base) => {
                    if pending_restore.contains(path) {
                        // The local item was preserved as a conflict copy; the
                        // cloud version must come back as canonical even if the
                        // cloud side did not change.
                        ensure!(remote_node.kind == "file", "pending conflict restore expected a file at {path}");
                        plan.actions.push(Action::Download { path: path.clone() });
                    } else if remote_node.kind == "dir" {
                        if has_remote_descendant(path, remote, baseline, &plan.stale_aliases) {
                            plan.actions.push(Action::CreateLocalDir { path: path.clone() });
                        } else if options.delete_remote {
                            plan.actions.push(Action::DeleteRemoteDir { path: path.clone() });
                        }
                    } else if base.remote_matches(remote_node) && base.kind == "file" {
                        if options.delete_remote {
                            plan.actions.push(Action::DeleteRemoteFile { path: path.clone() });
                        }
                    } else {
                        // Cloud edit vs local deletion: restore the newer cloud
                        // file locally rather than discarding it.
                        plan.conflicts += 1;
                        plan.actions.push(Action::Download { path: path.clone() });
                    }
                }
            },
            (None, None) => plan.absent.push(path.clone()),
        }
    }
    if !held.is_empty() {
        // An ancestor rename or directory delete would also move a held
        // subtree or erase its baseline. Independent siblings may still sync.
        plan.renames.retain(|(from, to)| !overlaps_any(&held, &from.to_lowercase()) && !overlaps_any(&held, &to.to_lowercase()));
        plan.actions.retain(|a| !matches!(a, Action::DeleteLocalDir { .. } | Action::DeleteRemoteDir { .. })
            || !overlaps_any(&held, &a.path().to_lowercase()));
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_file(hash: &str, size: u64, modified: u64) -> LocalNode {
        LocalNode { kind: "file".into(), hash: hash.into(), size, modified }
    }
    fn remote_file(id: i64, name: &str, fsha: &str, size: u64, mtime: i64, fver: i64) -> RemoteNode {
        RemoteNode { group_id: 1, id, parent_id: 0, kind: "file".into(), name: name.into(), size, mtime, fver, fsha: fsha.into() }
    }
    fn base_for(_path: &str, local: &LocalNode, remote: &RemoteNode) -> Baseline {
        Baseline::from_parts(local, remote)
    }
    fn h(ch: &str) -> String {
        ch.repeat(64)
    }

    #[test]
    fn unrelated_new_files_sync_in_their_respective_directions() {
        let mut local = BTreeMap::new();
        local.insert("local.txt".to_string(), local_file(&h("a"), 3, 100));
        local.insert("same.txt".to_string(), local_file(&h("b"), 3, 100));
        let mut remote = BTreeMap::new();
        remote.insert("remote.txt".to_string(), remote_file(7, "remote.txt", "aa", 4, 100, 1));
        remote.insert("same.txt".to_string(), remote_file(8, "same.txt", "bb", 3, 100, 1));
        let plan = plan_actions(&local, &remote, &BTreeMap::new(), &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.conflicts, 1, "both-created same path is a conflict under copy policy");
        assert!(plan.actions.contains(&Action::Upload { path: "local.txt".into() }));
        assert!(plan.actions.contains(&Action::Download { path: "remote.txt".into() }));
        // same.txt has no baseline and a conflict-free content match cannot be
        // proven (WPS only reports SHA-1), so copy policy preserves local.
        assert!(plan.renames.iter().any(|(from, _)| from == "same.txt"));
    }

    #[test]
    fn copy_policy_preserves_local_edit_as_conflict_copy() {
        let mut local = BTreeMap::new();
        local.insert("doc.txt".into(), local_file(&h("1"), 5, 10));
        let mut remote = BTreeMap::new();
        remote.insert("doc.txt".into(), remote_file(9, "doc.txt", "abc", 5, 10, 2));
        let mut base = BTreeMap::new();
        let baseline_local = local_file(&h("0"), 5, 5);
        let baseline_remote = remote_file(9, "doc.txt", "old", 5, 5, 1);
        base.insert("doc.txt".into(), base_for("doc.txt", &baseline_local, &baseline_remote));
        let plan = plan_actions(&local, &remote, &base, &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.conflicts, 1);
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].0, "doc.txt");
        assert!(plan.renames[0].1.starts_with("doc (conflict "), "unexpected conflict name {}", plan.renames[0].1);

        // Next round: the original path is remote-only and pending-restore, so
        // the cloud version is downloaded regardless of delete policy.
        let local_after: BTreeMap<String, LocalNode> = BTreeMap::new();
        let planned = plan_actions(&local_after, &remote, &base, &SyncOptions::default(), &BTreeSet::from(["doc.txt".into()]), &mut BTreeSet::new()).unwrap();
        assert_eq!(planned.actions, vec![Action::Download { path: "doc.txt".into() }]);
    }

    #[test]
    fn latest_policy_chooses_the_newer_side_with_local_tie_break() {
        let baseline_local = local_file(&h("0"), 5, 1_000);
        let mut base = BTreeMap::new();
        base.insert("doc.txt".into(), base_for("doc.txt", &baseline_local, &remote_file(1, "doc.txt", "old", 5, 1, 1)));

        let mut local = BTreeMap::new();
        local.insert("doc.txt".into(), local_file(&h("1"), 5, 5_000_000_000));
        let mut remote = BTreeMap::new();
        remote.insert("doc.txt".into(), remote_file(2, "doc.txt", "new", 5, 4, 2));
        let latest = SyncOptions::default().with_conflict_policy(ConflictPolicy::Latest);
        let plan = plan_actions(&local, &remote, &base, &latest, &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.actions, vec![Action::Upload { path: "doc.txt".into() }]);

        // Equal timestamps favour the local file.
        let plan = plan_actions(&local, &remote, &base, &latest, &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.actions, vec![Action::Upload { path: "doc.txt".into() }]);

        // Remote newer -> download.
        remote.get_mut("doc.txt").unwrap().mtime = 6;
        remote.get_mut("doc.txt").unwrap().fver = 3;
        let plan = plan_actions(&local, &remote, &base, &latest, &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.actions, vec![Action::Download { path: "doc.txt".into() }]);
    }

    #[test]
    fn unchanged_files_follow_deletion_flags() {
        let local_node = local_file(&h("a"), 5, 10);
        let remote_node = remote_file(3, "gone.txt", "sha", 5, 10, 1);
        let mut base = BTreeMap::new();
        base.insert("gone.txt".into(), base_for("gone.txt", &local_node, &remote_node));

        let mut local = BTreeMap::new();
        local.insert("gone.txt".into(), local_node.clone());
        let plan = plan_actions(&local, &BTreeMap::new(), &base, &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.actions, vec![Action::DeleteLocalFile { path: "gone.txt".into() }]);

        let keep = SyncOptions::default().keep_deleted();
        let plan = plan_actions(&local, &BTreeMap::new(), &base, &keep, &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert!(plan.actions.is_empty(), "keep_deleted must not delete an unchanged local file");

        let mut local_changed = local.clone();
        local_changed.insert("gone.txt".into(), local_file(&h("b"), 5, 20));
        let plan = plan_actions(&local_changed, &BTreeMap::new(), &base, &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan.actions, vec![Action::Upload { path: "gone.txt".into() }], "local edit must survive a cloud deletion");
    }

    #[test]
    fn new_directories_are_remembered_or_created() {
        let dir = |path: &str| RemoteNode { kind: "dir".into(), name: path.into(), ..remote_file(4, path, "", 0, 0, 0) };
        let mut local = BTreeMap::new();
        local.insert("both".into(), LocalNode { kind: "dir".into(), hash: String::new(), size: 0, modified: 0 });
        local.insert("local-only".into(), LocalNode { kind: "dir".into(), hash: String::new(), size: 0, modified: 0 });
        let mut remote = BTreeMap::new();
        remote.insert("both".into(), dir("both"));
        remote.insert("remote-only".into(), dir("remote-only"));
        let plan = plan_actions(&local, &remote, &BTreeMap::new(), &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert!(plan.actions.contains(&Action::RememberDir { path: "both".into() }));
        assert!(plan.actions.contains(&Action::CreateRemoteDir { path: "local-only".into() }));
        assert!(plan.actions.contains(&Action::CreateLocalDir { path: "remote-only".into() }));
        assert!(plan.renames.is_empty());
    }

    #[test]
    fn case_aliases_block_actions_and_retirement_in_the_plan() {
        let item = local_file(&h("a"), 5, 10);
        let cloud = remote_file(7, "budget.txt", "sha", 5, 10, 1);
        let base = Baseline::from_parts(&item, &cloud);
        let local = BTreeMap::from([
            ("Budget.txt".into(), item.clone()), ("restored".into(), item.clone()),
            ("Docs/new".into(), item.clone()), ("other".into(), item),
        ]);
        let remote = BTreeMap::from([("budget.txt".into(), cloud)]);
        let baseline = BTreeMap::from([
            ("Budget.txt".into(), base.clone()), ("BUDGET.txt".into(), base.clone()), ("Restored".into(), base.clone()),
            ("Docs".into(), base.clone()), ("docs".into(), base),
        ]);
        let mut held = BTreeSet::new();
        let plan = plan_actions(&local, &remote, &baseline, &SyncOptions::default(), &BTreeSet::new(), &mut held).unwrap();
        assert_eq!(held, BTreeSet::from(["BUDGET.txt".into(), "Budget.txt".into(), "budget.txt".into()]));
        assert_eq!(plan.actions, vec![Action::Upload { path: "Docs/new".into() },
            Action::Upload { path: "other".into() }, Action::Upload { path: "restored".into() }]);
        assert!(plan.renames.is_empty());
        assert_eq!(plan.absent, ["Docs", "Restored", "docs"]);
        assert!(plan.conflicts > 0);
        let next = plan_actions(&local, &BTreeMap::new(), &baseline, &SyncOptions::default(), &BTreeSet::new(), &mut held).unwrap();
        assert_eq!(next.actions, plan.actions, "hold persists across planning rounds");
        assert_eq!(next.absent, plan.absent);
    }

    #[test]
    fn case_alias_stale_rows_never_authorize_deletion() {
        let item = local_file(&h("a"), 5, 10);
        let cloud = remote_file(7, "old", "sha", 5, 10, 1);
        let baseline = BTreeMap::from([("old".into(), Baseline::from_parts(&item, &cloud))]);
        let local = BTreeMap::from([("Old".into(), item)]);
        let remote = BTreeMap::from([("Old".into(), RemoteNode { name: "Old".into(), ..cloud })]);
        for conflict_policy in [ConflictPolicy::Copy, ConflictPolicy::Local, ConflictPolicy::Remote, ConflictPolicy::Latest] {
            for (delete_local, delete_remote) in [(true, true), (true, false), (false, true), (false, false)] {
                let options = SyncOptions { delete_local, delete_remote, conflict_policy, ..SyncOptions::default() };
                let plan = |l: &_, r: &_| plan_actions(l, r, &baseline, &options, &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
                let upload = plan(&local, &BTreeMap::new());
                assert_eq!(upload.actions, [Action::Upload { path: "Old".into() }]);
                assert_eq!(upload.absent, ["old"]);
                let download = plan(&BTreeMap::new(), &remote);
                assert_eq!(download.actions, [Action::Download { path: "Old".into() }]);
                assert_eq!(download.absent, ["old"]);
                let pair = plan(&local, &remote);
                assert!(pair.actions.is_empty() && pair.renames.is_empty() && pair.absent.is_empty());
                assert_eq!(pair.conflicts, 0);
                assert_eq!(pair.rekeys.len(), 1);
            }
        }
    }

    #[test]
    fn case_alias_interrupted_retirement_cannot_delete_a_child_or_parent() {
        let item = local_file(&h("a"), 5, 10);
        let cloud = remote_file(7, "dir/Doc", "sha", 5, 10, 1);
        let dir = RemoteNode { kind: "dir".into(), ..remote_file(4, "dir", "", 0, 0, 0) };
        let base = Baseline::from_parts(&item, &cloud);
        let baseline = BTreeMap::from([("dir".into(), Baseline::for_dir(&dir)), ("dir/Doc".into(), base.clone()),
            ("dir/doc".into(), Baseline { remote_name: "dir/doc".into(), ..base })]);
        let local = BTreeMap::from([("dir".into(), LocalNode { kind: "dir".into(), ..item.clone() }), ("dir/Doc".into(), item)]);
        let remote = BTreeMap::from([("dir".into(), dir), ("dir/Doc".into(), cloud)]);
        let plan = |l: &_, r: &_| plan_actions(l, r, &baseline, &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
        assert_eq!(plan(&local, &BTreeMap::new()).actions,
            [Action::CreateRemoteDir { path: "dir".into() }, Action::Upload { path: "dir/Doc".into() }]);
        assert_eq!(plan(&BTreeMap::new(), &remote).actions,
            [Action::CreateLocalDir { path: "dir".into() }, Action::Download { path: "dir/Doc".into() }]);
    }

    #[test]
    fn case_alias_requires_a_unique_unchanged_pair_and_no_pending_restore() {
        let item = local_file(&h("a"), 5, 10);
        let cloud = remote_file(7, "docs/file", "sha", 5, 10, 1);
        let base = Baseline::from_parts(&item, &cloud);
        let local = BTreeMap::from([("Docs/file".into(), item)]);
        let remote = BTreeMap::from([("Docs/file".into(), RemoteNode { name: "Docs/file".into(), ..cloud })]);
        let baseline = BTreeMap::from([("docs/file".into(), base.clone())]);
        for pending in ["DOCS", "DOCS/FILE", "DOCS/FILE/child"] {
            let mut held = BTreeSet::new();
            let plan = plan_actions(&local, &remote, &baseline, &SyncOptions::default(), &BTreeSet::from([pending.into()]), &mut held).unwrap();
            assert!(held.contains("docs/file") && held.contains("Docs/file"));
            assert!(plan.actions.is_empty() && plan.renames.is_empty() && plan.absent.is_empty() && plan.rekeys.is_empty());
        }
        for baseline in [
            BTreeMap::from([("docs/file".into(), Baseline { remote_id: 8, ..base.clone() })]),
            BTreeMap::from([("docs/file".into(), Baseline { fver: 2, ..base.clone() })]),
            BTreeMap::from([("docs/file".into(), base.clone()), ("DOCS/file".into(), base)]),
        ] {
            let plan = plan_actions(&local, &remote, &baseline, &SyncOptions::default(), &BTreeSet::new(), &mut BTreeSet::new()).unwrap();
            assert_eq!(plan.conflicts, 1);
            assert!(plan.actions.is_empty() && plan.rekeys.is_empty());
            assert_eq!(plan.renames[0].0, "Docs/file");
            assert_eq!(plan.absent.len(), baseline.len());
        }
    }

    #[test]
    fn path_validation_matches_windows_rules() {
        assert!(valid_path("Team/report.txt"));
        assert!(!valid_path("../escape"));
        assert!(!valid_path("a/../b"));
        assert!(!valid_path("CON.txt"));
        assert!(!valid_path("bad:name"));
        assert!(!valid_path(".cloudsync-work/x"));
    }
}
