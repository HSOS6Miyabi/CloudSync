//! Bidirectional, ID-aware WPS Cloud Drive synchronization.
//!
//! WPS has no endpoint that accepts CloudSync's native protocol, and its
//! folders may already contain user data. This engine therefore keeps a local
//! SQLite baseline of WPS file identities plus last-synced local content hashes:
//! * remote/cloud changes are discovered by complete, paginated listings and
//!   WPS revision fields (`fver`, `mtime`, `fsize`, `fsha`);
//! * local changes use CloudSync's BLAKE3 entry hashes with an mtime/size cache;
//! * only one-sided changes apply automatically;
//! * concurrent edits preserve both copies: the cloud version stays canonical
//!   and the local edit is renamed to a conflict copy and uploaded next pass;
//! * roots are pinned by numeric IDs so changing a display name cannot redirect
//!   a destructive operation. Root containers are never renamed or deleted.

use wps365_sdk::client::{TransferProgress, WpsClient, WpsFile, WpsIdentity, WpsSpace};
use super::explorer_progress::{Direction,ExplorerPlan};
use crate::cloud::{self, wps_placeholder_at, WpsCloud};
use crate::exclusions::Rules;
use crate::model::{self, Entry, Entries, Workspace};
use crate::remote_store::Config;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_REMOTE_NODES: usize = 500_000;
const MAX_DEPTH: usize = 96;

// A missing workspace fingerprint cannot establish the transform provenance
// of an existing upload journal, whether pending or previously confirmed.
fn missing_transform_fingerprint_has_history(db:&Connection)->Result<bool>{
    let kind:Option<String>=db.query_row("SELECT type FROM sqlite_master WHERE name='wps_upload_revision' COLLATE NOCASE",[],|r|r.get(0)).optional()?;
    Ok(match kind.as_deref(){
        None=>false,
        Some("table")=>db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision)",[],|r|r.get::<_,i64>(0))?!=0,
        Some(_)=>true,
    })
}


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Options {
    /// `drive` synchronizes every accessible WPS space. `folders` uses the
    /// explicit `folders=group:file,...` selection.
    pub scope: String,
    #[serde(default)]
    pub folders: String,
    #[serde(default = "yes")]
    pub delete_remote: bool,
    #[serde(default = "yes")]
    pub delete_local: bool,
    #[serde(default = "default_interval")]
    pub check_seconds: u64,
    /// Optional Windows Cloud Filter Files-On-Demand projection. Off by default
    /// so WPS workspaces remain ordinary local files unless explicitly enabled.
    #[serde(default)]
    pub cloud_files: bool,
    /// How two concurrently changed files are reconciled. `copy` (default)
    /// preserves the local edit as a conflict copy and keeps the remote version
    /// canonical; `latest` lets the newer mtime win (a tie favours local);
    /// `local` uploads the local file over the remote version; `remote`
    /// downloads the remote version over the local file. File/directory type
    /// mismatches always preserve a conflict copy.
    #[serde(default = "default_conflict_policy")]
    pub conflict_policy: String,
    /// Preferred thumbnail source for the CloudSync HTTP `/v1/thumbnail`
    /// endpoint: `local` (default, old behaviour), `cloud`/`cloud_first`
    /// (native WPS cloud thumbnail, automatic local fallback on any cloud
    /// failure) or `local_first` (local, then cloud when local is unavailable).
    /// Normalised to `local`, `cloud_first` or `local_first`.
    #[serde(default = "default_thumbnail_policy")]
    pub thumbnail_policy: String,
}

fn yes() -> bool {
    true
}
fn default_interval() -> u64 {
    60
}
fn default_conflict_policy() -> String {
    "copy".into()
}
fn default_thumbnail_policy() -> String {
    "local".into()
}

impl Options {
    pub fn from_config(config: &Config) -> Result<Self> {
        // Versioned deletion modes are unsupported by this CLI. The parser must
        // not ignore them and fall back to the legacy (enabled) deletion defaults.
        ensure!(!config.options.contains_key("delete_remote_mode") && !config.options.contains_key("delete_local_mode"), "WPS deletion policy is unsupported by this version; refusing to sync");
        let scope = config.options.get("scope").map(|v| v.trim().to_ascii_lowercase()).unwrap_or_else(|| "drive".into());
        ensure!(matches!(scope.as_str(), "drive" | "folders"), "WPS option scope must be 'drive' or 'folders'");
        let folders = config.options.get("folders").cloned().unwrap_or_default();
        if scope == "folders" {
            ensure!(!super::parse_folders(&folders)?.is_empty(), "WPS folders scope requires at least one selected folder");
        }
        let boolean = |key: &str, fallback: bool| -> Result<bool> {
            match config.options.get(key).map(|v| v.trim().to_ascii_lowercase()) {
                None => Ok(fallback),
                Some(value) if matches!(value.as_str(), "true" | "1" | "yes" | "on") => Ok(true),
                Some(value) if matches!(value.as_str(), "false" | "0" | "no" | "off") => Ok(false),
                Some(_) => bail!("WPS option {key} must be true or false"),
            }
        };
        let check_seconds = match config.options.get("check_seconds") {
            Some(value) => {
                let seconds: u64 = value.parse().context("WPS check_seconds must be a positive integer")?;
                ensure!((10..=86_400).contains(&seconds), "WPS check_seconds must be between 10 and 86400");
                seconds
            }
            None => default_interval(),
        };
        let conflict_policy = config.options.get("conflict_policy").map(|v| v.trim().to_ascii_lowercase()).unwrap_or_else(|| "copy".into());
        ensure!(matches!(conflict_policy.as_str(), "copy" | "latest" | "local" | "remote"), "WPS option conflict_policy must be copy, latest, local, or remote");
        let thumbnail_policy = wps365_sdk::cloud_media::ThumbnailPolicy::from_config(config)
            .context("validate WPS thumbnail policy option")?
            .as_str()
            .to_owned();
        Ok(Self {
            scope,
            folders,
            delete_remote: boolean("delete_remote", true)?,
            delete_local: boolean("delete_local", true)?,
            check_seconds,
            cloud_files: boolean("cloud_files", false)?,
            conflict_policy,
            thumbnail_policy,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct UploadRevision { id:String, hash:String, size:u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Baseline {
    #[serde(default)]
    upload_revision: Option<UploadRevision>,
    kind: String,
    hash: String,
    size: u64,
    local_mtime: u64,
    local_file_key: String,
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
    fn local_entry(&self) -> Entry {
        Entry {
            kind: self.kind.clone(),
            hash: self.hash.clone(),
            size: self.size,
            modified: self.local_mtime,
            file_key: self.local_file_key.clone(),
            ..Entry::default()
        }
    }
    fn from_parts(local: &Entry, remote: &WpsFile, parent_id: i64) -> Self {
        Self {
            upload_revision: None,
            kind: if remote.is_folder() { "dir".into() } else { "file".into() },
            hash: local.hash.clone(),
            size: local.size,
            local_mtime: local.modified,
            local_file_key: local.file_key.clone(),
            group_id: remote.groupid,
            remote_id: remote.id,
            parent_id,
            remote_name: remote.fname.clone(),
            fver: remote.fver,
            remote_mtime: remote.mtime,
            remote_size: remote.fsize.max(0) as u64,
            fsha: remote.fsha.clone(),
        }
    }
    fn dir(group_id: i64, remote_id: i64, parent_id: i64, remote_name: &str, remote_mtime: i64, fver: i64) -> Self {
        Self {
            upload_revision: None,
            kind: "dir".into(),
            hash: String::new(),
            size: 0,
            local_mtime: 0,
            local_file_key: String::new(),
            group_id,
            remote_id,
            parent_id,
            remote_name: remote_name.to_owned(),
            fver,
            remote_mtime,
            remote_size: 0,
            fsha: String::new(),
        }
    }
    fn local_matches(&self, local: &Entry) -> bool {
        self.kind == local.kind && self.hash == local.hash && self.size == local.size
    }
}

#[derive(Clone, Debug)]
struct Root {
    display: String,
    group_id: i64,
    folder_id: i64,
}

#[derive(Clone, Debug)]
struct RemoteNode {
    path: String,
    group_id: i64,
    id: i64,
    parent_id: i64,
    kind: String,
    remote_name: String,
    size: u64,
    mtime: i64,
    fver: i64,
    fsha: String,
    is_root: bool,
}

impl RemoteNode {
    fn from_file(path: String, file: &WpsFile, parent_id: i64, is_root: bool) -> Self {
        Self {
            path,
            group_id: file.groupid,
            id: file.id,
            parent_id,
            kind: if file.is_folder() { "dir".into() } else { "file".into() },
            remote_name: file.fname.clone(),
            size: file.fsize.max(0) as u64,
            mtime: file.mtime,
            fver: file.fver,
            fsha: file.fsha.clone(),
            is_root,
        }
    }
    fn as_file(&self) -> WpsFile {
        WpsFile {
            id: self.id,
            groupid: self.group_id,
            parentid: self.parent_id,
            fname: self.remote_name.clone(),
            fsize: self.size as i64,
            ftype: if self.kind == "dir" { "folder".into() } else { "file".into() },
            ctime: 0,
            mtime: self.mtime,
            fver: self.fver,
            fsha: self.fsha.clone(),
            deleted: false,
        }
    }
}

#[derive(Clone, Debug)]
enum Action {
    Conflict { path: String },
    CreateRemoteDir { path: String },
    CreateLocalDir { path: String },
    DeleteRemoteDir { path: String },
    DeleteLocalDir { path: String },
    UploadNew { path: String },
    UpdateFile { path: String },
    DownloadFile { path: String },
    CreatePlaceholder { path: String },
    UpdatePlaceholder { path: String },
    DeleteLocalPlaceholder { path: String },
    DeleteRemoteFile { path: String },
    DeleteLocalFile { path: String },
}

impl Action {
    fn path(&self) -> &str {
        match self {
            Self::Conflict { path }
            | Self::CreateRemoteDir { path }
            | Self::CreateLocalDir { path }
            | Self::DeleteRemoteDir { path }
            | Self::DeleteLocalDir { path }
            | Self::UploadNew { path }
            | Self::UpdateFile { path }
            | Self::DownloadFile { path }
            | Self::CreatePlaceholder { path }
            | Self::UpdatePlaceholder { path }
            | Self::DeleteLocalPlaceholder { path }
            | Self::DeleteRemoteFile { path }
            | Self::DeleteLocalFile { path } => path,
        }
    }
    fn phase(&self) -> u8 {
        match self {
            Self::Conflict { .. } => 0,
            Self::CreateRemoteDir { .. } | Self::CreateLocalDir { .. } => 1,
            Self::UploadNew { .. } | Self::UpdateFile { .. } | Self::DownloadFile { .. } | Self::CreatePlaceholder { .. } | Self::UpdatePlaceholder { .. } => 2,
            Self::DeleteRemoteFile { .. } | Self::DeleteLocalFile { .. } | Self::DeleteLocalPlaceholder { .. } => 3,
            Self::DeleteRemoteDir { .. } | Self::DeleteLocalDir { .. } => 4,
        }
    }
    fn depth(&self) -> usize {
        self.path().matches('/').count()
    }
}

pub struct WpsSync {
    w: Workspace,
    db: Connection,
    client: Arc<WpsClient>,
    options: Options,
    roots: Vec<Root>,
    baseline: BTreeMap<String, Baseline>,
    provider: Option<WpsCloud>,
    pin_errors_active: bool,
    pause_hydration: crate::pause_hydration::Policy,
}

fn scope_binding(info: &wps365_sdk::client::LoginInfo, options: &Options, roots: &[Root]) -> Result<String> {
    let selections: Vec<(i64,i64)> = roots.iter().map(|r| (r.group_id,r.folder_id)).collect();
    Ok(model::digest(&serde_json::to_vec(&serde_json::json!({
        "userid": info.userid, "companyid": info.companyid, "scope": options.scope,
        "roots": selections,
    }))?))
}

impl WpsSync {
    pub fn open(root: &Path, state: &Path, config: &Config) -> Result<Self> {
        Self::open_staged(root,state,config,false,crate::pause_hydration::Policy::Allow)
    }
    /// Normal desktop CLI startup: publish fixed phases, never provider text.
    pub fn open_reported(root:&Path,state:&Path,config:&Config)->Result<Self>{
        Self::open_staged(root,state,config,true,crate::pause_hydration::Policy::Allow)
    }
    pub fn open_reported_with_pause_hydration(root:&Path,state:&Path,config:&Config,policy:crate::pause_hydration::Policy)->Result<Self>{
        Self::open_staged(root,state,config,true,policy)
    }
    fn open_staged(root:&Path,state:&Path,config:&Config,reporting:bool,pause_hydration:crate::pause_hydration::Policy)->Result<Self>{
        use super::startup::{self,Stage,Code};
        let mut phase=Stage::Options;
        let mut enter=|next:Stage|{phase=next;if reporting{startup::stage(next)}};
        let result=(||->Result<Self>{
        enter(Stage::Options);
        ensure!(config.backend == "wps", "WPS sync requires backend 'wps'");
        let options = Options::from_config(config)?;
        #[cfg(not(windows))]
        ensure!(!options.cloud_files, "WPS option cloud_files (Files On-Demand) requires Windows");
        enter(Stage::Workspace);
        let w = Workspace::open(root, state)?;
        enter(Stage::SessionConfiguration);
        let client = Arc::new(WpsClient::from_config(config, Some(&w.state))?);
        let transforms_active = client.transform_active();
        enter(Stage::SignIn);
        let info = client.authenticate().context("sign in to WPS")?;
        enter(Stage::Spaces);
        let spaces = client.list_spaces().context("list WPS spaces")?;
        enter(Stage::Scope);
        let mut roots = resolve_roots(config, &options, &spaces, &client)?;
        if reporting&&roots.is_empty(){return Err(startup::explicit(Stage::Scope,Code::ScopeUnavailable))}
        ensure!(!roots.is_empty(), "no WPS spaces or folders are available for this account");
        if reporting&&roots.iter().any(|r|r.display.eq_ignore_ascii_case(model::WORK)){return Err(startup::explicit(Stage::Scope,Code::ReservedRoot))}
        ensure!(roots.iter().all(|r|!r.display.eq_ignore_ascii_case(model::WORK)),
            "a selected WPS root uses the reserved local metadata name .cloudsync-work; remote object has not been changed");
        // Stable identity binding: account + numeric selected roots. Display
        // names and cookies are deliberately excluded.
        enter(Stage::Binding);
        let binding = scope_binding(&info, &options, &roots)?;
        enter(Stage::Index);
        let db = Connection::open(w.state.join("wps-sync.db")).context("open WPS sync state")?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;",
        )?;
        let previous: Option<String> = db.query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0)).optional()?;
        if let Some(previous) = previous {
            if reporting&&previous!=binding{return Err(startup::explicit(Stage::Binding,Code::StateBindingMismatch))}
            ensure!(previous == binding, "WPS sync state belongs to a different account or folder selection; use a new index directory or the original selection");
        } else {
            db.execute("INSERT INTO wps_meta VALUES('binding',?1)", [&binding])?;
        }
        // Transparent compression/encryption changes the bytes stored in WPS.
        // Bind the workspace to the non-secret transform fingerprint so a
        // changed key/mode cannot silently mix plaintext and ciphertext objects.
        enter(Stage::Transforms);
        let transform_fingerprint = client.transform_fingerprint().unwrap_or_else(|| "off".to_owned());
        let previous_transform: Option<String> = db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'", [], |r| r.get(0)).optional()?;
        if let Some(previous) = previous_transform {
            if reporting&&previous!=transform_fingerprint{return Err(startup::explicit(Stage::Transforms,Code::TransformMismatch))}
            ensure!(
                previous == transform_fingerprint,
                "WPS transparent transform configuration changed for this workspace; restore the original transform settings or use a new index directory"
            );
        } else {
            let history_present=missing_transform_fingerprint_has_history(&db)?;
            if reporting&&history_present{return Err(startup::explicit(Stage::Transforms,Code::TransformMismatch))}
            ensure!(!history_present,"WPS transform provenance is missing for existing upload history; retain the original index");
            let baseline_count: i64 = db.query_row("SELECT COUNT(*) FROM wps_base", [], |r| r.get(0))?;
            if reporting&&baseline_count!=0&&transform_fingerprint!="off"{return Err(startup::explicit(Stage::Transforms,Code::TransformMismatch))}
            ensure!(
                baseline_count == 0 || transform_fingerprint == "off",
                "enabling transparent transform on an existing plaintext WPS workspace requires a new index directory or a fresh full upload"
            );
            db.execute("INSERT INTO wps_meta VALUES('transform_fingerprint',?1)", [&transform_fingerprint])?;
        }
        enter(Stage::Index);
        db.execute_batch("CREATE TABLE IF NOT EXISTS wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),confirmed_id INTEGER,confirmed_ver INTEGER); CREATE INDEX IF NOT EXISTS wps_upload_revision_pending ON wps_upload_revision(path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) WHERE confirmed_id IS NULL; CREATE INDEX IF NOT EXISTS wps_upload_revision_adopt ON wps_upload_revision(path,group_id,parent_id,remote_name,hash,size,confirmed_ver DESC,id);")?;
        let mut baseline = BTreeMap::new();
        {
            let mut query = db.prepare("SELECT path,data FROM wps_base ORDER BY path")?;
            let rows = query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (path, data) = row?;
                let item: Baseline = serde_json::from_str(&data).with_context(|| format!("decode WPS baseline {path}"))?;
                baseline.insert(path, item);
            }
        }
        // Root display labels are pinned only by ID. Keep names in memory for
        // presentation; duplicate/colliding names are disambiguated by ID.
        let mut used = HashSet::new();
        for root_item in roots.iter_mut() {
            let base = root_item.display.clone();
            let mut suffix = if root_item.folder_id != 0 { root_item.folder_id } else { root_item.group_id };
            while !used.insert(root_item.display.to_lowercase()) {
                root_item.display = format!("{base} ({suffix})");
                suffix = suffix.wrapping_add(1);
            }
        }
        enter(Stage::CloudProvider);
        let mut provider = None;
        if options.cloud_files && transforms_active {
            if reporting{startup::warning(Stage::CloudProvider,Code::CloudProviderUnavailable)}
            eprintln!("WPS transparent transforms are enabled; Files On-Demand is disabled and files are downloaded as ordinary local files");
        }
        if options.cloud_files && !transforms_active {
            let initial=crate::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
            match WpsCloud::start_with_pause_hydration(&w.root,client.clone(),initial) {
                Ok(connected) => provider = Some(connected),
                Err(error) => {
                    if cloud::owned_root(&w.root)? {
                        return Err(error).context("WPS Files On-Demand is enabled but the existing Cloud Filter root could not be connected");
                    }
                    // The configuration may be shared with a machine that has
                    // no Cloud Filter. Match the UI promise: keep synchronizing
                    // normally and download files unless placeholders are live.
                    if reporting{startup::warning(Stage::CloudProvider,Code::CloudProviderUnavailable)}
                    eprintln!("WPS Files On-Demand unavailable; downloading files normally");
                }
            }
        } else if cloud::owned_root(&w.root)? {
            // A previous WPS Files-On-Demand (or other CloudSync cloud) run
            // left this root registered. With the option off, restore ordinary
            // local files so later reads do not depend on a provider callback.
            let initial=crate::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
            let mut connected = WpsCloud::start_with_pause_hydration(&w.root,client.clone(),initial).context("connect WPS Files On-Demand to restore existing online-only files")?;
            let hydrated = cloud::hydrate_tree(&w.root);
            let disconnected = connected.disconnect();
            drop(connected);
            if initial{hydrated.context("Could not download files while pause hydration is rejected; resume syncing before disabling WPS Files On-Demand")?;}else{hydrated.context("download online-only files before disabling WPS Files On-Demand")?;}
            disconnected.context("disconnect WPS Cloud Filter provider")?;
            cloud::revert_tree(&w.root, false)?;
            cloud::ensure_plain_tree(&w.root)?;
            cloud::unregister(&w.root)?;
        }
        Ok(Self { w, db, client, options, roots, baseline, provider, pin_errors_active: false, pause_hydration })
        })();
        drop(enter);
        if reporting{result.map_err(|error|startup::tag(phase,error))}else{result}
    }

    fn save_baseline(&self, path: &str, value: &Baseline) -> Result<()> {
        let data=serde_json::to_string(value)?;
        self.db.prepare_cached(
            "INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",
        )?.execute(params![path, data])?;
        Ok(())
    }

    fn remove_baseline(&self, path: &str) -> Result<()> {
        self.db.prepare_cached("DELETE FROM wps_base WHERE path=?1")?.execute([path])?;
        Ok(())
    }

    fn remove_baseline_tree(&self, path: &str) -> Result<()> {
        self.db.execute("DELETE FROM wps_base WHERE path=?1 OR path LIKE ?2 ESCAPE '\\'", params![path, format!("{}/%", escape_like(path))])?;
        Ok(())
    }

    /// Files with server-converted download content (ProcessOn `.pof`) may not
    /// have a local length equal to the listing's `fsize`, so they are always
    /// downloaded normally. Everything else regular can be an online placeholder.
    fn placeholder_eligible(path: &str) -> bool {
        !path.to_ascii_lowercase().ends_with(".pof")
    }

    /// Build the placeholder identity for a remote file if this version is a
    /// regular, non-converted file that fits in a Cloud Filter identity.
    fn placeholder_identity(&self, path: &str, node: &RemoteNode) -> Option<WpsIdentity> {
        if self.client.transform_active() || node.kind != "file" || !Self::placeholder_eligible(path) {
            return None;
        }
        let identity = WpsIdentity::new(path, node.group_id, node.id, node.fver, node.size, node.mtime, &node.fsha);
        identity.validate().ok()?;
        if serde_json::to_vec(&identity).ok()?.len() > 4096 {
            return None;
        }
        Some(identity)
    }

    /// Identity of the WPS placeholder that a clean scanned entry represents,
    /// or `None` when the local path is an ordinary file or a dirty placeholder
    /// (whose actual contents must be hashed and uploaded).
    fn clean_placeholder(&self, path: &str, entry: &Entry) -> Option<WpsIdentity> {
        if self.provider.is_none() || entry.kind != "file" {
            return None;
        }
        let p = self.w.path(path).ok()?;
        let identity = wps_placeholder_at(&p, path).ok()??;
        (entry.hash == identity.hash() && entry.size == identity.size).then_some(identity)
    }

    fn new_file_action(&self, path: &str, node: &RemoteNode) -> Action {
        if self.provider.is_some() && self.placeholder_identity(path, node).is_some() {
            Action::CreatePlaceholder { path: path.to_owned() }
        } else {
            Action::DownloadFile { path: path.to_owned() }
        }
    }

    /// The single visibility predicate shared by local scanning, remote
    /// snapshotting and baseline pruning: only paths under a selected root,
    /// not excluded and without hidden/dot segments may participate in sync.
    /// Excluded and hidden cloud items are therefore left untouched and are
    /// not represented in the baseline.
    fn is_synced_path(&self, rules: &Rules, name: &str) -> bool {
        let under_root = self.roots.iter().any(|root| name == root.display || name.starts_with(&format!("{}/", root.display)));
        under_root && !rules.excludes(name) && !name.split('/').any(|segment| segment.starts_with('.'))
    }

    fn prune_unsynced_baseline(&mut self, rules: &Rules) -> Result<()> {
        let stale: Vec<String> = self.baseline.keys().filter(|path| !self.is_synced_path(rules, path)).cloned().collect();
        for path in stale {
            self.remove_baseline(&path)?;
            self.baseline.remove(&path);
        }
        Ok(())
    }

    /// Resolve a file/file conflict where both sides changed according to
    /// `conflict_policy`. `copy` keeps the existing conflict-copy behavior.
    fn conflict_policy_action(&self, path: &str, local: &Entry, remote: &RemoteNode) -> Action {
        match self.options.conflict_policy.as_str() {
            "local" => Action::UpdateFile { path: path.to_owned() },
            "remote" => Action::DownloadFile { path: path.to_owned() },
            "latest" => {
                let remote_nanos = (remote.mtime.max(0) as u64).saturating_mul(1_000_000_000);
                if local.modified >= remote_nanos {
                    Action::UpdateFile { path: path.to_owned() }
                } else {
                    Action::DownloadFile { path: path.to_owned() }
                }
            }
            _ => Action::Conflict { path: path.to_owned() },
        }
    }

    /// After a rename/move keep a clean placeholder's Cloud Filter identity
    /// pointing at the new path and revision without hydrating its data.
    fn settle_placeholder_after_move(&mut self, path: &str, next: &WpsIdentity, entry: &mut Entry, base: &mut Baseline) -> Result<()> {
        let Some(provider) = self.provider.as_ref() else { return Ok(()) };
        let p = self.w.path(path)?;
        let Ok(Some(current)) = wps_placeholder_at(&p, path) else { return Ok(()) };
        if entry.kind != "file" || current.hash() != entry.hash || current.size != entry.size {
            return Ok(());
        }
        if current.path == next.path && current.fver == next.fver && current.remote_mtime == next.remote_mtime && current.size == next.size && current.fsha == next.fsha {
            return Ok(());
        }
        match provider.reidentify(&p, &current, next) {
            Ok(()) => {
                base.hash = next.hash();
                base.size = next.size;
                base.local_mtime = next.modified_nanos();
                entry.hash = base.hash.clone();
                entry.size = base.size;
                entry.modified = base.local_mtime;
            }
            Err(error) => eprintln!("WPS placeholder identity update after rename failed for {path}: {error:#}"),
        }
        Ok(())
    }

    fn resolve_remote_node(&self, remote: &BTreeMap<String, RemoteNode>, path: &str, kind: &str) -> Result<RemoteNode> {
        let found = remote.get(path).with_context(|| format!("WPS node disappeared during sync: {path}"))?;
        ensure!(found.kind == kind, "WPS node changed type during sync: {path}");
        Ok(found.clone())
    }

    fn remote_snapshot(&self, rules: &Rules) -> Result<BTreeMap<String, RemoteNode>> {
        let mut nodes = BTreeMap::new();
        for root in &self.roots {
            let virtual_file = WpsFile {
                id: root.folder_id,
                groupid: root.group_id,
                parentid: -1,
                fname: root.display.clone(),
                ftype: "folder".into(),
                ..WpsFile::default()
            };
            nodes.insert(root.display.clone(), RemoteNode::from_file(root.display.clone(), &virtual_file, -1, true));
            self.walk_remote(&root.display, root.group_id, root.folder_id, 1, rules, &mut nodes)?;
        }
        Ok(nodes)
    }

    fn walk_remote(&self, prefix: &str, group_id: i64, parent_id: i64, depth: usize, rules: &Rules, out: &mut BTreeMap<String, RemoteNode>) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "WPS directory nesting exceeds {MAX_DEPTH} levels below {prefix}");
        let mut children = self.client.list_children(group_id, parent_id)?;
        children.sort_by(|a, b| a.fname.to_lowercase().cmp(&b.fname.to_lowercase()).then(a.id.cmp(&b.id)));
        let mut used: HashSet<String> = HashSet::new();
        for child in children {
            ensure!(child.id != 0 && !child.fname.is_empty(), "WPS returned an invalid directory entry under {prefix}");
            let base = safe_segment(&child.fname, child.id);
            // The reserved local work/index namespace is never mapped or
            // traversed, even if a same-name object already exists remotely.
            if base.eq_ignore_ascii_case(model::WORK){
                eprintln!("WPS reserved local metadata name excluded; remote object unchanged: {prefix}/{base}");
                continue;
            }
            let mut segment = base.clone();
            let mut suffix = child.id;
            if !used.insert(segment.to_lowercase()) {
                loop {
                    segment = truncate_utf8(&format!("{base} ({suffix})"), 180);
                    if used.insert(segment.to_lowercase()) {
                        break;
                    }
                    suffix = suffix.wrapping_add(1);
                }
            }
            let path = format!("{prefix}/{segment}");
            ensure!(model::valid_path(&path), "WPS entry sanitized to an unsupported local path: {path}");
            if !self.is_synced_path(rules, &path) {
                continue;
            }
            if out.len() >= MAX_REMOTE_NODES {
                bail!("WPS folder contains more than {MAX_REMOTE_NODES} entries below {prefix}; narrow the selected folders");
            }
            let node = RemoteNode::from_file(path.clone(), &child, parent_id, false);
            let is_dir = node.kind == "dir";
            let path_for_children = path.clone();
            out.insert(path, node);
            if is_dir {
                self.walk_remote(&path_for_children, group_id, child.id, depth + 1, rules, out)?;
            }
        }
        Ok(())
    }

    fn scan_local(&self, rules: &Rules) -> Result<BTreeMap<String, Entry>> {
        let prefixes: Vec<String> = self.roots.iter().map(|r| r.display.clone()).collect();
        for prefix in &prefixes {
            let path = self.w.path(prefix)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) => ensure!(metadata.is_dir() && !metadata.file_type().is_symlink(), "WPS sync root is not a local directory: {prefix}"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&path).with_context(|| format!("create local WPS sync root {prefix}"))?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(provider)=self.provider.as_ref(){
            provider.reconcile_exclusions(&self.w,&prefixes,rules)?;
        }
        let mut old: Entries = self.baseline.iter().map(|(path, base)| (path.clone(), base.local_entry())).collect();
        let mut out = BTreeMap::new();
        let old_lookup = std::mem::take(&mut old);
        self.w.scan_each_filtered(
            false,
            |name| Ok(old_lookup.get(name).cloned()),
            |name, entry, _| {
                if is_root(&prefixes, &name) {
                    return Ok(());
                }
                out.insert(name, entry);
                Ok(())
            },
            |name| self.is_synced_path(rules,name),
        )?;
        Ok(out)
    }

    fn subtree_remote_changed(&self, prefix: &str, remote: &BTreeMap<String, RemoteNode>) -> bool {
        for (path, base) in self.baseline.iter() {
            if !is_descendant(path, prefix) {
                continue;
            }
            let Some(node) = remote.get(path) else { return true };
            if !matches_base_remote(base, node) {
                return true;
            }
        }
        remote.iter().any(|(path, node)| {
            !node.is_root && is_descendant(path, prefix) && !self.baseline.contains_key(path)
        })
    }

    fn subtree_local_changed(&self, prefix: &str, local: &BTreeMap<String, Entry>) -> bool {
        for (path, entry) in local.iter() {
            if !is_descendant(path, prefix) {
                continue;
            }
            match self.baseline.get(path) {
                None => return true,
                Some(base) if !base.local_matches(entry) => return true,
                _ => {}
            }
        }
        false
    }

    /// Detect unambiguous file renames/moves before the ordinary three-way
    /// plan. Remote moves are paired by stable `(group_id, file_id)`; local
    /// moves are paired only when exactly one missing baseline file and one new
    /// local file share the same content hash. Unpaired cases fall back to
    /// ordinary upload-new/remove-old reconciliation, which is slower but safe.
    fn reconcile_file_renames(
        &mut self,
        local: &mut BTreeMap<String, Entry>,
        remote: &mut BTreeMap<String, RemoteNode>,
    ) -> Result<()> {
        let root_display: Vec<String> = self.roots.iter().map(|r| r.display.clone()).collect();
        let parent_ready_local = |parent: &str, local: &BTreeMap<String, Entry>| {
            parent.is_empty() || root_display.iter().any(|r| r == parent) || local.get(parent).is_some_and(|e| e.kind == "dir")
        };
        // 1. Remote renames/moves by stable ID -> rename local in place.
        let baseline_snapshot: Vec<(String, Baseline)> = self.baseline.iter().map(|(p, b)| (p.clone(), b.clone())).collect();
        for (old, base) in &baseline_snapshot {
            if base.kind != "file" || remote.contains_key(old) {
                continue;
            }
            let Some((new_path, node)) = remote
                .iter()
                .find(|(path, n)| n.id == base.remote_id && n.group_id == base.group_id && path.as_str() != old.as_str() && n.kind == "file")
                .map(|(p, n)| (p.clone(), n.clone()))
            else {
                continue;
            };
            let Some(local_old) = local.get(old).cloned() else { continue };
            if local_old.kind != "file" || local.contains_key(&new_path) {
                continue;
            }
            let (parent, _) = split_parent(&new_path);
            if !parent_ready_local(parent, local) {
                // If the remote parent is a known directory, materialize the
                // local parent directory; otherwise let ordinary planning
                // download into a newly discovered folder first.
                if remote.get(parent).is_some_and(|n| n.kind == "dir") {
                    fs::create_dir_all(self.w.path(parent)?)?;
                } else {
                    continue;
                }
            }
            fs::rename(self.w.path(old)?, self.w.path(&new_path)?).with_context(|| format!("apply remote WPS rename {old} -> {new_path}"))?;
            self.baseline.remove(old);
            self.remove_baseline(old)?;
            let mut moved_local = local_old.clone();
            let mut refreshed = base.clone();
            refreshed.group_id = node.group_id;
            refreshed.remote_id = node.id;
            refreshed.parent_id = node.parent_id;
            refreshed.remote_name = node.remote_name.clone();
            refreshed.remote_mtime = node.mtime;
            refreshed.remote_size = node.size;
            refreshed.fver = node.fver;
            refreshed.fsha = node.fsha.clone();
            refreshed.local_mtime = local_old.modified;
            refreshed.local_file_key = local_old.file_key.clone();
            if let Some(next) = self.placeholder_identity(&new_path, &node) {
                self.settle_placeholder_after_move(&new_path, &next, &mut moved_local, &mut refreshed)?;
            }
            local.remove(old);
            local.insert(new_path.clone(), moved_local);
            self.save_baseline(&new_path, &refreshed)?;
            self.baseline.insert(new_path.clone(), refreshed);
            Self::activity(&new_path, "downloaded", base.size);
        }

        // 2. Local renames/moves: unique same-hash pairing.
        let mut missing: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (path, base) in &self.baseline {
            if base.kind == "file" && !local.contains_key(path) && remote.get(path).is_some_and(|n| n.kind == "file" && matches_base_remote(base, n)) {
                missing.entry(base.hash.clone()).or_default().push(path.clone());
            }
        }
        let mut new_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (path, entry) in local.iter() {
            if entry.kind == "file" && !self.baseline.contains_key(path) && !remote.contains_key(path) {
                new_files.entry(entry.hash.clone()).or_default().push(path.clone());
            }
        }
        for (hash, old_paths) in missing {
            if old_paths.len() != 1 {
                continue;
            }
            let Some(candidates) = new_files.get(&hash) else { continue };
            if candidates.len() != 1 {
                continue;
            }
            let old = old_paths[0].clone();
            let new_path = candidates[0].clone();
            let Some(base) = self.baseline.get(&old).cloned() else { continue };
            let Some(entry) = local.get(&new_path).cloned() else { continue };
            let Some(old_remote) = remote.get(&old).cloned() else { continue };
            let (new_parent, new_segment) = split_parent(&new_path);
            if new_segment.starts_with('.') || !parent_ready_local(new_parent, local) {
                continue;
            }
            let (target_group, target_parent) = if new_parent.is_empty() {
                bail!("WPS rename target has no root: {new_path}");
            } else if let Some(root) = self.roots.iter().find(|r| r.display == new_parent) {
                (root.group_id, root.folder_id)
            } else if let Some(parent_node) = remote.get(new_parent).filter(|node| node.kind == "dir") {
                // The rename/move target parent must still exist in the current
                // remote snapshot; a stale baseline parent is not enough.
                (parent_node.group_id, parent_node.id)
            } else {
                continue;
            };
            if let Some(parent_node) = remote.get(new_parent) {
                if parent_node.kind != "dir" || parent_node.group_id != target_group || parent_node.id != target_parent {
                    continue;
                }
            }
            if new_parent.is_empty() {
                // Root path itself is never a child; handled by empty parent
                // only if a root display name was passed above.
            }
            let renamed = new_segment != base.remote_name;
            let moved = target_group != base.group_id || target_parent != base.parent_id;
            if renamed {
                self.client.rename(base.group_id, base.remote_id, new_segment).with_context(|| format!("rename WPS file {old} -> {new_segment}"))?;
            }
            if moved {
                self.client.move_node(base.group_id, base.remote_id, target_group, target_parent).with_context(|| format!("move WPS file {old} -> {new_path}"))?;
            }
            if renamed || moved {
                let metadata = self.confirm_rename_move(base.remote_id, &new_segment, target_parent, target_group)?;
                let node = RemoteNode::from_file(new_path.clone(), &metadata, target_parent, false);
                remote.remove(&old);
                remote.insert(new_path.clone(), node.clone());
                self.baseline.remove(&old);
                self.remove_baseline(&old)?;
                let mut updated = base.clone();
                updated.group_id = target_group;
                updated.parent_id = target_parent;
                updated.remote_name = new_segment.to_owned();
                updated.remote_mtime = metadata.mtime;
                updated.remote_size = metadata.fsize.max(0) as u64;
                updated.fver = metadata.fver;
                updated.fsha = metadata.fsha.clone();
                updated.local_mtime = entry.modified;
                updated.local_file_key = entry.file_key.clone();
                let mut moved_entry = entry.clone();
                if let Some(next) = self.placeholder_identity(&new_path, &node) {
                    self.settle_placeholder_after_move(&new_path, &next, &mut moved_entry, &mut updated)?;
                }
                local.insert(new_path.clone(), moved_entry.clone());
                self.save_baseline(&new_path, &updated)?;
                self.baseline.insert(new_path.clone(), updated);
                // Keep the old remote entry visible in the map? The old path
                // no longer exists; planning will see missing old baseline.
                let _ = old_remote;
                Self::activity(&new_path, "uploaded", moved_entry.size);
            }
        }
        Ok(())
    }

    /// Rename/move API calls may be eventually consistent. Require metadata to
    /// confirm the exact target name/parent/group before moving the local entry
    /// or baseline; a stale or failed move must not be recorded as successful.
    fn confirm_rename_move(&self, file_id: i64, expected_name: &str, expected_parent: i64, expected_group: i64) -> Result<WpsFile> {
        let mut last = None;
        for attempt in 0..8 {
            let metadata = self.client.metadata(file_id)?;
            if metadata.id == file_id && metadata.fname == expected_name && metadata.parentid == expected_parent && metadata.groupid == expected_group {
                return Ok(metadata);
            }
            last = Some(metadata);
            if attempt < 7 {
                std::thread::sleep(Duration::from_millis(150 * (attempt as u64 + 1).min(4)));
            }
        }
        bail!(
            "WPS rename/move was not confirmed for file {file_id}: expected name {expected_name:?}, parent {expected_parent}, group {expected_group}; last metadata {last:?}"
        );
    }

    fn plan(&mut self, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>) -> Result<Vec<Action>> {
        let mut paths: BTreeSet<String> = BTreeSet::new();
        paths.extend(local.keys().cloned());
        paths.extend(remote.iter().filter(|(_, n)| !n.is_root).map(|(p, _)| p.clone()));
        paths.extend(self.baseline.keys().cloned());
        let mut actions = Vec::new();
        let mut skip: BTreeSet<String> = BTreeSet::new();
        let mut restore_local: Vec<String> = Vec::new();
        let mut restore_remote: Vec<String> = Vec::new();

        for path in paths {
            if skip.iter().any(|prefix| path == *prefix || is_descendant(&path, prefix)) {
                continue;
            }
            let base = self.baseline.get(&path).cloned();
            let l = local.get(&path);
            let r = remote.get(&path);

            if restore_local.iter().any(|prefix| path == *prefix || is_descendant(&path, prefix)) {
                if let Some(node) = r {
                    if node.kind == "dir" {
                        if !l.is_some_and(|e| e.kind == "dir") {
                            actions.push(Action::CreateLocalDir { path: path.clone() });
                        } else {
                            self.save_baseline(&path, &Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver))?;
                            self.baseline.insert(path.clone(), Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver));
                        }
                    } else if !l.is_some_and(|e| e.kind == "dir") {
                        if l.is_none() {
                            actions.push(self.new_file_action(&path, node));
                        } else {
                            actions.push(Action::DownloadFile { path: path.clone() });
                        }
                    } else {
                        // Local directory survived at a path where remote now
                        // has a file. Resolve via conflict rather than replace
                        // silently.
                        actions.push(Action::Conflict { path: path.clone() });
                    }
                } else if self.baseline.contains_key(&path) {
                    // Remote deleted this previously synced path while another
                    // part of the subtree changed: restore the current remote
                    // shape, which no longer contains this entry.
                    self.remove_baseline(&path)?;
                    self.baseline.remove(&path);
                }
                continue;
            }
            if restore_remote.iter().any(|prefix| path == *prefix || is_descendant(&path, prefix)) {
                if let Some(entry) = l {
                    if entry.kind == "dir" {
                        if !r.is_some_and(|n| n.kind == "dir") {
                            actions.push(Action::CreateRemoteDir { path: path.clone() });
                        }
                    } else {
                        let remote_is_unchanged_same = match (&base, r) {
                            (Some(b), Some(n)) if b.kind == "file" && n.kind == "file" => b.local_matches(entry) && matches_base_remote(b, n),
                            _ => false,
                        };
                        if remote_is_unchanged_same {
                            actions.push(Action::DownloadFile { path: path.clone() });
                        } else {
                            actions.push(Action::UploadNew { path: path.clone() });
                        }
                    }
                } else if self.baseline.contains_key(&path) {
                    // Local deleted this path while another part of the subtree
                    // changed: recreate the remote from what remains locally.
                    self.remove_baseline(&path)?;
                    self.baseline.remove(&path);
                }
                continue;
            }

            // Kind changes and simultaneous edits are handled as conflict
            // operations. The conflict executor also detects equal content and
            // simply adopts the baseline in that case.
            let both = l.zip(r);
            if let Some((le, re)) = both {
                if base.is_none() && le.kind == "dir" && re.kind == "dir" {
                    // Directories are containers with no content of their own.
                    // Matching directories that predate the baseline are
                    // adopted instead of renamed into a spurious conflict copy;
                    // their children are reconciled individually below.
                    let mut refreshed = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                    refreshed.local_mtime = le.modified;
                    refreshed.local_file_key = le.file_key.clone();
                    self.save_baseline(&path, &refreshed)?;
                    self.baseline.insert(path.clone(), refreshed);
                    continue;
                }
                if le.kind == "file" && re.kind == "file" {
                    if let Some(identity) = self.clean_placeholder(&path, le) {
                        if identity.group_id == re.group_id && identity.file_id == re.id && identity.fver == re.fver && identity.size == re.size && identity.fsha == re.fsha {
                            // The local clean placeholder already represents the
                            // current remote version (for example after a crash
                            // between updating the placeholder and committing the
                            // baseline). Adopt it instead of treating the
                            // synthetic hash as a local edit or conflict.
                            let mut refreshed = Baseline::from_parts(&identity.entry(), &re.as_file(), re.parent_id);
                            refreshed.local_file_key = le.file_key.clone();
                            self.save_baseline(&path, &refreshed)?;
                            self.baseline.insert(path.clone(), refreshed);
                            continue;
                        }
                    }
                }
            }
            if let Some((le, re)) = both {
                let kind_changed = le.kind != re.kind;
                let both_changed = match &base {
                    Some(base) if base.kind != le.kind || base.kind != re.kind => true,
                    Some(base) if base.kind == "file" && le.kind == "file" && re.kind == "file" => !base.local_matches(le) && !matches_base_remote(base, re),
                    Some(_) => false,
                    None => true,
                };
                if kind_changed || both_changed {
                    let file_policy = !kind_changed
                        && le.kind == "file"
                        && re.kind == "file"
                        && base.as_ref().is_none_or(|b| b.kind == "file")
                        && self.options.conflict_policy != "copy";
                    if file_policy {
                        actions.push(self.conflict_policy_action(&path, le, re));
                    } else {
                        actions.push(Action::Conflict { path: path.clone() });
                    }
                    skip.insert(path.clone());
                    continue;
                }
            }

            match base {
                Some(base) if base.kind == "dir" => {
                    match (l, r) {
                        (Some(le), Some(re)) if le.kind == "dir" && re.kind == "dir" => {
                            // Directories are containers. Identity changes and
                            // metadata changes are recorded; children drive work.
                            let mut refreshed = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                            refreshed.local_mtime = le.modified;
                            refreshed.local_file_key = le.file_key.clone();
                            self.save_baseline(&path, &refreshed)?;
                            self.baseline.insert(path.clone(), refreshed);
                        }
                        (None, Some(re)) if re.kind == "dir" => {
                            if self.subtree_remote_changed(&path, remote) || !self.options.delete_remote {
                                restore_local.push(path.clone());
                                actions.push(Action::CreateLocalDir { path: path.clone() });
                            } else {
                                actions.push(Action::DeleteRemoteDir { path: path.clone() });
                                skip.insert(path.clone());
                            }
                        }
                        (Some(le), None) if le.kind == "dir" => {
                            if self.subtree_local_changed(&path, local) || !self.options.delete_local {
                                restore_remote.push(path.clone());
                                actions.push(Action::CreateRemoteDir { path: path.clone() });
                            } else {
                                actions.push(Action::DeleteLocalDir { path: path.clone() });
                                skip.insert(path.clone());
                            }
                        }
                        (Some(le), Some(_)) if le.kind == "file" => {
                            actions.push(Action::Conflict { path: path.clone() });
                            skip.insert(path.clone());
                        }
                        (Some(le), None) if le.kind == "file" => {
                            // Remote directory disappeared and the local side is
                            // now a file: upload the replacement as a new file.
                            actions.push(Action::UploadNew { path: path.clone() });
                            skip.insert(path.clone());
                        }
                        (None, Some(re)) => {
                            // Remote directory became a file while local dir is gone.
                            actions.push(self.new_file_action(&path, re));
                            skip.insert(path.clone());
                        }
                        (None, None) => {
                            self.remove_baseline_tree(&path)?;
                            self.baseline.retain(|key, _| key != &path && !is_descendant(key, &path));
                        }
                        _ => {
                            actions.push(Action::Conflict { path: path.clone() });
                            skip.insert(path.clone());
                        }
                    }
                }
                Some(base) if base.kind == "file" => match (l, r) {
                    (None, None) => {
                        self.remove_baseline(&path)?;
                        self.baseline.remove(&path);
                    }
                    (None, Some(re)) if re.kind == "file" => {
                        if matches_base_remote(&base, re) && !self.options.delete_remote {
                            actions.push(self.new_file_action(&path, re));
                        } else if matches_base_remote(&base, re) {
                            actions.push(Action::DeleteRemoteFile { path: path.clone() });
                        } else {
                            actions.push(self.new_file_action(&path, re));
                        }
                    }
                    (Some(le), None) if le.kind == "file" => {
                        if base.local_matches(le) && !self.options.delete_local {
                            actions.push(Action::UploadNew { path: path.clone() });
                        } else if base.local_matches(le) {
                            if self.clean_placeholder(&path, le).is_some() {
                                actions.push(Action::DeleteLocalPlaceholder { path: path.clone() });
                            } else {
                                actions.push(Action::DeleteLocalFile { path: path.clone() });
                            }
                        } else {
                            actions.push(Action::UploadNew { path: path.clone() });
                        }
                    }
                    (Some(le), None) if le.kind == "dir" => {
                        // A former file was replaced by a local directory after
                        // the remote file was deleted. Recreate remotely.
                        actions.push(Action::CreateRemoteDir { path: path.clone() });
                    }
                    (None, Some(re)) if re.kind == "dir" => {
                        // A former file was deleted locally and replaced by a
                        // remote directory. Remove the stale file baseline.
                        self.remove_baseline(&path)?;
                        self.baseline.remove(&path);
                        actions.push(Action::CreateLocalDir { path: path.clone() });
                        skip.insert(path.clone());
                    }
                    (Some(le), Some(re)) if le.kind == "file" && re.kind == "file" => {
                        let lc = !base.local_matches(le);
                        let rc = !matches_base_remote(&base, re);
                        if lc && rc {
                            actions.push(Action::Conflict { path: path.clone() });
                        } else if lc {
                            actions.push(Action::UpdateFile { path: path.clone() });
                        } else if rc {
                            if self.clean_placeholder(&path, le).is_some() && self.placeholder_identity(&path, re).is_some() {
                                actions.push(Action::UpdatePlaceholder { path: path.clone() });
                            } else {
                                actions.push(Action::DownloadFile { path: path.clone() });
                            }
                        } else {
                            // Content and remote revision are unchanged. Update
                            // the cached local metadata without writing a file.
                            let mut refreshed = base.clone();
                            refreshed.local_mtime = le.modified;
                            refreshed.local_file_key = le.file_key.clone();
                            self.save_baseline(&path, &refreshed)?;
                            self.baseline.insert(path.clone(), refreshed);
                        }
                    }
                    _ => {
                        actions.push(Action::Conflict { path: path.clone() });
                        skip.insert(path.clone());
                    }
                },
                _ => match (l, r) {
                    (Some(le), Some(re)) if le.kind == "dir" && re.kind == "dir" => {
                        let refreshed = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                        let mut refreshed = refreshed;
                        refreshed.local_mtime = le.modified;
                        refreshed.local_file_key = le.file_key.clone();
                        self.save_baseline(&path, &refreshed)?;
                        self.baseline.insert(path.clone(), refreshed);
                    }
                    (Some(le), None) if le.kind == "dir" => {
                        actions.push(Action::CreateRemoteDir { path: path.clone() });
                    }
                    (None, Some(re)) if re.kind == "dir" => {
                        actions.push(Action::CreateLocalDir { path: path.clone() });
                    }
                    (Some(le), None) if le.kind == "file" => {
                        actions.push(Action::UploadNew { path: path.clone() });
                    }
                    (None, Some(re)) if re.kind == "file" => {
                        actions.push(self.new_file_action(&path, re));
                    }
                    (Some(_), Some(_)) => {
                        // Both exist with no baseline (already-covered equal
                        // kinds were handled above). Preserve both sides.
                        actions.push(Action::Conflict { path: path.clone() });
                        skip.insert(path.clone());
                    }
                    (None, None) => {}
                    _ => {}
                },
            }
        }
        actions.sort_by(|a, b| a.phase().cmp(&b.phase()).then_with(|| match a.phase() {
            1 => a.depth().cmp(&b.depth()).then_with(|| a.path().cmp(b.path())),
            3 if matches!(a, Action::DeleteRemoteDir { .. } | Action::DeleteLocalDir { .. }) => b.depth().cmp(&a.depth()),
            0 => b.depth().cmp(&a.depth()),
            _ => a.path().cmp(b.path()),
        }));
        Ok(actions)
    }

    fn activity(path: &str, action: &str, size: u64) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        println!("ACTIVITY {}", serde_json::json!({"path": path, "action": action, "size": size, "time": now}));
    }

    /// Copy a local file to a temporary upload source and return its actual
    /// BLAKE3 hash. Clean WPS placeholders carry a synthetic entry hash, so the
    /// real content is computed while the read callback hydrates the file.
    fn snapshot_local(&self, path: &str, entry: &Entry) -> Result<(tempfile::NamedTempFile, String, String, u64)> {
        use sha1::Digest;
        let source = self.w.path(path)?;
        let placeholder = entry.kind == "file"
            && wps_placeholder_at(&source, path).ok().flatten().is_some_and(|id| id.hash() == entry.hash && id.size == entry.size);
        let mut file = fs::File::open(&source)?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.w.work)?;
        let mut hasher = blake3::Hasher::new();
        let mut sha1 = sha1::Sha1::new();
        let mut size = 0u64;
        let mut buffer = vec![0u8; 1024 * 1024];
        use std::io::{Read, Write};
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            sha1.update(&buffer[..count]);
            temp.write_all(&buffer[..count])?;
            size += count as u64;
        }
        temp.flush()?;
        let hash = hasher.finalize().to_hex().to_string();
        if placeholder {
            ensure!(size == entry.size, "placeholder changed while staging: {path}");
        } else {
            ensure!(size == entry.size && hash == entry.hash, "local file changed while staging: {path}");
        }
        let sha1 = sha1.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();
        Ok((temp, hash, sha1, size))
    }

    // Exact local candidate retained before mutation in the bound private index.
    fn upload_archive_dir(&self)->Result<PathBuf>{
        self.w.verify()?;let state=self.w.state.canonicalize()?;ensure!(state==self.w.state,"upload history state replaced");let dir=state.join("wps-upload-history-v1");
        if !dir.exists(){
            #[cfg(windows)] crate::managed_local_security::create_private(&dir)?;
            #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&dir)?;}
            #[cfg(not(any(windows,unix)))] bail!("upload history requires private local storage");
        }
        let md=fs::symlink_metadata(&dir)?;ensure!(md.is_dir()&&!md.file_type().is_symlink()&&dir.canonicalize()?==dir,"unsafe upload history directory");
        #[cfg(windows)] crate::managed_local_security::private_dir(&dir)?;
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;ensure!(md.permissions().mode()&0o077==0,"upload history directory not private");}Ok(dir)
    }
    fn upload_archive_path(&self,r:&UploadRevision)->Result<PathBuf>{ensure!(r.id.len()==32&&r.id.bytes().all(|b|b.is_ascii_hexdigit())&&crate::ordinary_file::valid_digest(&r.hash),"invalid upload revision");Ok(self.upload_archive_dir()?.join(format!("{}.revision",r.id)))}
    fn read_upload_revision(&self,r:&UploadRevision,out:&mut impl std::io::Write)->Result<()>{let p=self.upload_archive_path(r)?;
        #[cfg(windows)] let mut f=crate::managed_local_security::private_archive_locked(&p)?;
        #[cfg(not(windows))] let mut f={let md=fs::symlink_metadata(&p)?;ensure!(md.is_file()&&!md.file_type().is_symlink(),"unsafe upload archive");fs::File::open(&p)?};
        let got=crate::ordinary_file::copy_checked(&mut f,out,r.size)?;ensure!(got.digest==r.hash&&got.size==r.size,"upload archive changed");Ok(())}
    fn stage_upload_revision(&self,path:&str,group_id:i64,parent_id:i64,remote_name:&str,existing:Option<&RemoteNode>,source:&Path,hash:&str,size:u64)->Result<UploadRevision>{
        ensure!(model::valid_path(path)&&crate::ordinary_file::valid_digest(hash)&&size<=i64::MAX as u64,"invalid upload revision");let expected_id=existing.map_or(0,|n|n.id);let expected_ver=existing.map_or(0,|n|n.fver);
        let prior:Option<String>=self.db.query_row("SELECT id FROM wps_upload_revision WHERE path=?1 AND group_id=?2 AND parent_id=?3 AND remote_name=?4 AND expected_id=?5 AND expected_ver=?6 AND hash=?7 AND size=?8 AND confirmed_id IS NULL ORDER BY id LIMIT 1",params![path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size],|r|r.get(0)).optional()?;
        if let Some(id)=prior{let r=UploadRevision{id,hash:hash.into(),size};self.read_upload_revision(&r,&mut std::io::sink())?;bail!("A previous upload remains unconfirmed. Reconcile its stored revision before any retry; local history is preserved.")}
        let r=UploadRevision{id:uuid::Uuid::new_v4().simple().to_string(),hash:hash.into(),size};let p=self.upload_archive_path(&r)?;let mut t=tempfile::NamedTempFile::new_in(p.parent().context("archive parent")?)?;let mut input=fs::File::open(source)?;
        let got=crate::ordinary_file::copy_checked(&mut input,&mut t,size)?;ensure!(got.digest==hash&&got.size==size,"upload source changed before archiving");t.as_file().sync_all()?;
        #[cfg(windows)] crate::managed_local_security::private_file(t.path())?;
        t.persist_noclobber(&p).map_err(|e|anyhow!("publish private upload history: {}",e.error))?;self.read_upload_revision(&r,&mut std::io::sink())?;
        self.db.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![r.id,path,group_id,parent_id,remote_name,expected_id,expected_ver,r.hash,r.size])?;Ok(r)
    }
    fn confirm_upload_revision(&self,r:&UploadRevision,group_id:i64,file_id:i64,version:i64)->Result<()>{ensure!(file_id>0&&version>0,"invalid confirmed upload revision");let n=self.db.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3 AND group_id=?4 AND hash=?5 AND size=?6 AND confirmed_id IS NULL",params![file_id,version,r.id,group_id,r.hash,r.size])?;ensure!(n==1,"upload revision confirmation lost");Ok(())}
    // If a process stopped after provider confirmation but before baseline save,
    // a fully verified matching remote and local plaintext can recover our receipt.
    fn adopt_observed_upload_revision(&self,path:&str,local:&Entry,remote:&RemoteNode)->Result<Option<UploadRevision>>{
        let row:Option<(String,Option<i64>)>=self.db.query_row("SELECT id,confirmed_id FROM wps_upload_revision WHERE path=?1 AND group_id=?2 AND parent_id=?3 AND remote_name=?4 AND hash=?5 AND size=?6 AND ((confirmed_id=?7 AND confirmed_ver<=?8) OR (confirmed_id IS NULL AND (expected_id=0 OR expected_id=?7) AND expected_ver<?8)) ORDER BY confirmed_ver DESC,id LIMIT 1",params![path,remote.group_id,remote.parent_id,remote.remote_name,local.hash,local.size,remote.id,remote.fver],|v|Ok((v.get(0)?,v.get(1)?))).optional()?;
        let Some((id,confirmed))=row else{return Ok(None)};let r=UploadRevision{id,hash:local.hash.clone(),size:local.size};self.read_upload_revision(&r,&mut std::io::sink())?;
        if confirmed.is_none(){self.confirm_upload_revision(&r,remote.group_id,remote.id,remote.fver)?;}Ok(Some(r))
    }
    // Local-only retained copies are outside selected remote roots and any normal
    // directory tree deletion. Existing unknown non-empty directories are never
    // taken over; the index records the actual directory identity.
    fn retained_upload_root(&self)->Result<PathBuf>{
        ensure!(!self.roots.iter().any(|root|root.display.eq_ignore_ascii_case(".cloudsync-retained")),"selected remote root collides with local retained upload directory");
        let dir=self.w.path(".cloudsync-retained")?;
        let prior:Option<String>=self.db.query_row("SELECT value FROM wps_meta WHERE key='upload_retained_identity'",[],|v|v.get(0)).optional()?;
        if !dir.exists(){ensure!(prior.is_none(),"retained upload directory missing; archive preserved");
            #[cfg(windows)] crate::managed_local_security::create_private(&dir)?;
            #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&dir)?;}
            #[cfg(not(any(windows,unix)))] bail!("retained upload requires private local storage");
        }
        let md=fs::symlink_metadata(&dir)?;ensure!(md.is_dir()&&!md.file_type().is_symlink(),"retained upload directory unsafe");
        #[cfg(windows)] crate::managed_local_security::private_dir(&dir)?;
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;ensure!(md.permissions().mode()&0o077==0,"retained upload directory not private");}
        let identity=model::file_key(&dir,&md);ensure!(!identity.is_empty(),"retained upload directory identity unavailable");
        if let Some(prior)=prior{ensure!(prior==identity,"retained upload directory replaced")}
        else{ensure!(fs::read_dir(&dir)?.next().is_none(),"unknown retained upload directory is not empty");self.db.execute("INSERT INTO wps_meta VALUES('upload_retained_identity',?1)",[&identity])?;}
        Ok(dir)
    }
    // A later remote revision cannot disprove concurrent last-writer-wins.
    // Publish the earlier acknowledged bytes as a deterministic no-clobber copy.
    fn preserve_upload_revision(&self,path:&str,base:&Baseline,remote:&BTreeMap<String,RemoteNode>,incoming_hash:Option<&str>)->Result<()>{
        let Some(r)=base.upload_revision.as_ref()else{return Ok(())};if incoming_hash==Some(r.hash.as_str()){return Ok(())}
        let Some(next)=remote.get(path)else{return Ok(())};if matches_base_remote(base,next){return Ok(())}
        if incoming_hash.is_none()&&!base.fsha.is_empty()&&!next.fsha.is_empty()&&base.remote_size==next.size&&base.fsha.eq_ignore_ascii_case(&next.fsha){return Ok(())}
        let confirmed:Option<(i64,i64,i64,String,u64)>=self.db.query_row("SELECT group_id,confirmed_id,confirmed_ver,hash,size FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NOT NULL",[&r.id],|v|Ok((v.get(0)?,v.get(1)?,v.get(2)?,v.get(3)?,v.get(4)?))).optional()?;
        ensure!(confirmed.as_ref().is_some_and(|(g,id,v,h,n)|*g==base.group_id&&*id==base.remote_id&&*v<=base.fver&&h==&r.hash&&*n==r.size),"upload revision identity changed");
        let (parent,name)=split_parent(path);let (stem,suffix)=split_extension(name);let segment=format!("{stem} (conflict copy upload {}){suffix}",r.id);let segment=if segment.encode_utf16().count()>240{format!("conflict copy upload {}.revision",r.id)}else{segment};let copy=if parent.is_empty(){format!(".cloudsync-retained/{segment}")}else{format!(".cloudsync-retained/{parent}/{segment}")};ensure!(model::valid_path(&copy),"cannot name retained upload revision");
        self.retained_upload_root()?;let dest=self.w.path(&copy)?;let dir=dest.parent().context("retained upload parent")?;fs::create_dir_all(dir)?;let dest=self.w.path(&copy)?;
        if dest.exists(){let current=self.w.inspect(&copy,None,true)?;ensure!(current.kind=="file"&&current.hash==r.hash&&current.size==r.size,"upload conflict destination occupied");return Ok(())}
        ensure!(!remote.contains_key(&copy),"upload conflict destination exists remotely; retain history");let mut t=tempfile::NamedTempFile::new_in(dest.parent().context("retained upload parent")?)?;self.read_upload_revision(r,&mut t)?;t.as_file().sync_all()?;
        #[cfg(windows)] crate::managed_local_security::private_file(t.path())?;
        t.persist_noclobber(&dest).map_err(|e|anyhow!("publish retained upload conflict: {}",e.error))?;let after=self.w.inspect(&copy,None,true)?;ensure!(after.kind=="file"&&after.hash==r.hash&&after.size==r.size,"retained upload verification failed");Self::activity(&copy,"conflict",r.size);if self.provider.is_some(){cloud::shell_sync_status(&dest,cloud::ShellSyncState::Conflict);}Ok(())
    }

    fn find_uploaded(&self, group_id: i64, parent_id: i64, name: &str, existing: Option<&RemoteNode>, committed: Option<&WpsFile>, expected_size: u64, expected_sha1: &str) -> Result<WpsFile> {
        let sha_matches = |a: &str, b: &str| -> bool { a.is_empty() || b.is_empty() || a.eq_ignore_ascii_case(b) };
        if let Some(committed) = committed {
            ensure!(committed.id != 0, "WPS commit returned an invalid file id for {name}");
            ensure!(committed.fname == name, "WPS commit returned unexpected name {:?} for {name}", committed.fname);
            ensure!(committed.parentid == 0 || committed.parentid == parent_id, "WPS commit returned unexpected parent {} for {name}", committed.parentid);
            ensure!(committed.groupid == 0 || committed.groupid == group_id, "WPS commit returned unexpected group {} for {name}", committed.groupid);
            ensure!(committed.fsize.max(0) as u64 == expected_size, "WPS commit returned size {} for {name}, expected {expected_size}", committed.fsize);
            ensure!(sha_matches(&committed.fsha, expected_sha1), "WPS commit returned checksum {:?} for {name}, expected {expected_sha1}", committed.fsha);
            if let Some(existing) = existing {
                ensure!(committed.id == existing.id, "WPS commit changed file id from {} to {} for {name}", existing.id, committed.id);
            }
        }
        let mut last = Vec::new();
        for attempt in 0..12 {
            last = self.client.list_children(group_id, parent_id)?;
            let matches: Vec<WpsFile> = last.iter().filter(|f| f.fname == name).cloned().collect();
            let candidate = if let Some(committed) = committed {
                matches
                    .iter()
                    .find(|f| f.id == committed.id && f.fver == committed.fver && f.fsize == committed.fsize && sha_matches(&f.fsha, &committed.fsha))
                    .cloned()
            } else if let Some(existing) = existing {
                matches
                    .iter()
                    .find(|f| f.id == existing.id && (f.fver != existing.fver || f.mtime != existing.mtime || f.fsize as u64 != existing.size))
                    .cloned()
            } else if matches.len() == 1 {
                Some(matches[0].clone())
            } else {
                None
            };
            if let Some(file) = candidate {
                let size_matches = file.fsize.max(0) as u64 == expected_size;
                let checksum_matches = sha_matches(&file.fsha, expected_sha1);
                if size_matches && checksum_matches {
                    return Ok(file);
                }
            }
            if attempt < 11 {
                std::thread::sleep(Duration::from_millis(250 * (attempt as u64 + 1).min(4)));
            }
        }
        let summary: Vec<String> = last.iter().filter(|f| f.fname == name).map(|f| format!("id={} fver={} mtime={} size={}", f.id, f.fver, f.mtime, f.fsize)).collect();
        bail!("WPS upload was committed but no listing entry confirmed size {expected_size} and sha1 {expected_sha1} for {name} (matches: {summary:?})");
    }

    /// A missing provider checksum is not a successful receipt. Fetch through
    /// the authorized ordinary SDK download into private staging, compare full
    /// logical bytes, and reobserve the exact same remote file/version before
    /// the local journal can confirm. This is evidence of observed content,
    /// NOT proof of CAS/ownership; external writers remain uncoordinated.
    fn verify_ambiguous_upload(&self,group:i64,parent:i64,name:&str,file:&WpsFile,logical_hash:&str,logical_size:u64,stored_size:u64,stored_sha1:&str)->Result<()>{
        let sha_valid=|s:&str|s.len()==40&&s.bytes().all(|b|b.is_ascii_hexdigit());
        ensure!(file.id>0&&file.fver>0&&file.fsize>=0&&(file.fsize as u64)==stored_size,"invalid observed upload revision");
        if sha_valid(&file.fsha)&&sha_valid(stored_sha1){
            ensure!(file.fsha.eq_ignore_ascii_case(stored_sha1),"observed upload checksum mismatch");
            return Ok(())
        }
        // Full verification is needed only without the normal provider
        // checksum; avoid doubling every ordinary upload's network transfer.
        let downloaded=self.client.download_to(group,file.id,&self.w.work)?;
        ensure!(downloaded.hash==logical_hash&&downloaded.size==logical_size&&downloaded.stored_size==stored_size,"unconfirmed upload content differs");
        if sha_valid(stored_sha1){ensure!(downloaded.stored_sha1.eq_ignore_ascii_case(stored_sha1),"unconfirmed stored upload checksum differs");}
        let candidates=self.client.list_children(group,parent)?;
        let mut exact=candidates.iter().filter(|f|f.id==file.id&&f.fver==file.fver&&f.fname==name&&f.groupid==group&&f.parentid==parent&&f.fsize==file.fsize);
        let current=exact.next().context("upload observation changed during verification")?;
        ensure!(exact.next().is_none(),"ambiguous uploaded revision");
        if !current.fsha.is_empty(){ensure!(sha_valid(&current.fsha)&&current.fsha.eq_ignore_ascii_case(&downloaded.stored_sha1),"upload observation checksum changed");}
        Ok(())
    }

    /// Re-inspect a path at action time and require it to still match the
    /// snapshot the planner used. `None` means the path must still be absent.
    fn ensure_local_unchanged(&self, path: &str, expected: Option<&Entry>) -> Result<()> {
        let current = self.w.inspect(path, None, true)?;
        match expected {
            Some(expected) => ensure!(current.same(expected), "local file changed since scan; retrying next pass: {path}"),
            None => ensure!(!current.exists(), "local path appeared since scan; retrying next pass: {path}"),
        }
        Ok(())
    }

    /// Verify a directory delete against the scanned snapshot, including newly
    /// appearing or modified visible children. Excluded/hidden children are
    /// outside synchronization and do not block the directory removal.
    fn verify_local_subtree(&self, path: &str, local: &BTreeMap<String, Entry>) -> Result<()> {
        let rules = Rules::read(&self.w.state)?;
        let dest = self.w.path(path)?;
        for entry in walkdir::WalkDir::new(&dest).min_depth(1) {
            let entry = entry?;
            let name = entry.path().strip_prefix(&self.w.root)?.to_str().context("non-UTF8 path")?.replace('\\', "/");
            if !self.is_synced_path(&rules, &name) {
                continue;
            }
            let current = self.w.inspect(&name, None, true)?;
            ensure!(local.get(&name).is_some_and(|expected| expected.same(&current)), "local directory changed since scan; retrying next pass: {name}");
        }
        for (name, expected) in local.iter() {
            if (name == path || is_descendant(name, path)) && self.is_synced_path(&rules, name) {
                let current = self.w.inspect(name, None, true)?;
                ensure!(current.same(expected), "local directory changed since scan; retrying next pass: {name}");
            }
        }
        Ok(())
    }

    fn unique_conflict_path(&self, path: &str, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>) -> Result<String> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let (parent, name) = split_parent(path);
        let (stem, suffix) = split_extension(name);
        for attempt in 0..1000u32 {
            let extra = if attempt == 0 { String::new() } else { format!(" {}", attempt + 1) };
            let segment = format!("{stem} (conflict copy {now}{extra}){suffix}");
            let candidate = if parent.is_empty() { segment } else { format!("{parent}/{segment}") };
            if !model::valid_path(&candidate) {
                continue;
            }
            if !local.contains_key(&candidate) && !remote.contains_key(&candidate) && !self.w.path(&candidate).is_ok_and(|p| p.exists()) {
                return Ok(candidate);
            }
        }
        bail!("cannot allocate a conflict-copy filename for {path}");
    }

    fn materialize_remote_subtree(&mut self, prefix: &str, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let mut nodes: Vec<&RemoteNode> = remote.values().filter(|n| !n.is_root && (n.path == prefix || is_descendant(&n.path, prefix))).collect();
        nodes.sort_by(|a, b| a.path.matches('/').count().cmp(&b.path.matches('/').count()).then_with(|| a.path.cmp(&b.path)));
        for node in nodes {
            if node.kind == "dir" {
                let path = self.w.path(&node.path)?;
                fs::create_dir_all(&path)?;
                let base = Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver);
                self.save_baseline(&node.path, &base)?;
                self.baseline.insert(node.path.clone(), base);
            } else {
                self.apply_download(&node.path, remote, None)?;
            }
        }
        Ok(())
    }

    fn apply_download(&mut self, path: &str, remote: &BTreeMap<String, RemoteNode>, expected_local: Option<&Entry>) -> Result<()> {
        self.apply_download_with_progress(path,remote,expected_local,None)
    }

    fn apply_download_with_progress(&mut self,path:&str,remote:&BTreeMap<String,RemoteNode>,expected_local:Option<&Entry>,progress:Option<&TransferProgress>)->Result<()>{
        let node = self.resolve_remote_node(remote, path, "file")?;
        self.ensure_local_unchanged(path, expected_local)?;
        if let Some(parent) = self.w.path(path)?.parent() {
            fs::create_dir_all(parent)?;
        }
        let download = self.client.download_to_with_progress(node.group_id, node.id, &self.w.work,progress)?;
        // WPS listing size/sha1 describe the real bytes for regular files.
        // Converted `.pof` exports may legitimately differ, so they keep only
        // the streamed download's own BLAKE3/size verification below.
        if Self::placeholder_eligible(path) {
            // Remote listing size/sha1 describe the stored object; download.size
            // and download.sha1 describe the decoded plaintext.
            ensure!(download.stored_size == node.size, "downloaded file size mismatch for {path}: expected {}, got {}", node.size, download.stored_size);
            if !node.fsha.is_empty() {
                ensure!(download.stored_sha1.eq_ignore_ascii_case(&node.fsha), "downloaded file sha1 mismatch for {path}");
            }
        }
        // The local file may have changed while the download was in flight.
        self.ensure_local_unchanged(path, expected_local)?;
        let dest = self.w.path(path)?;
        if dest.is_dir() {
            bail!("cannot replace local directory with downloaded file: {path}");
        }
        if let Some(base)=self.baseline.get(path){self.preserve_upload_revision(path,base,remote,Some(&download.hash))?;}
        self.ensure_local_unchanged(path, expected_local)?;
        let expected_hash = download.hash.clone();
        let downloaded_size = download.size;
        // MoveFileEx cannot reliably replace a Cloud Filter placeholder with an
        // ordinary file; detach the placeholder first. Clean placeholders are
        // normally updated in place, so this is the safe fallback path.
        if cloud::is_placeholder(&dest) {
            fs::remove_file(&dest).with_context(|| format!("remove online-only placeholder before replacing {path}"))?;
        }
        download.file.persist(&dest).map_err(|e| anyhow!("replace local file {path}: {}", e.error))?;
        let local = self.w.inspect(path, None, true)?;
        ensure!(local.kind == "file" && local.hash == expected_hash && local.size == downloaded_size, "downloaded file failed local verification: {path}");
        let mut base = Baseline::from_parts(&local, &node.as_file(), node.parent_id);
        if let Some(old)=self.baseline.get(path){if old.remote_id==node.id&&old.group_id==node.group_id&&old.upload_revision.as_ref().is_some_and(|r|r.hash==local.hash&&r.size==local.size){base.upload_revision=old.upload_revision.clone();}}
        if base.upload_revision.is_none(){base.upload_revision=self.adopt_observed_upload_revision(path,&local,&node)?;}
        self.remove_baseline_tree(path)?;
        self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
        self.save_baseline(path, &base)?;
        self.baseline.insert(path.to_owned(), base);
        Self::activity(path, "downloaded", downloaded_size);
        Ok(())
    }

    fn apply_create_placeholder(&mut self, path: &str, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let node = self.resolve_remote_node(remote, path, "file")?;
        self.ensure_local_unchanged(path, None)?;
        let Some(identity) = self.placeholder_identity(path, &node) else { return self.apply_download(path, remote, None) };
        let Some(provider) = self.provider.as_ref() else { return self.apply_download(path, remote, None) };
        if let Some(parent) = self.w.path(path)?.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = self.w.path(path)?;
        if dest.exists() {
            bail!("local path appeared before placeholder creation; retrying next pass: {path}");
        }
        match provider.create(&dest, &identity) {
            Ok(()) => {
                let mut base = Baseline::from_parts(&identity.entry(), &node.as_file(), node.parent_id);
                base.local_file_key = model::file_key(&dest, &fs::symlink_metadata(&dest)?);
                self.remove_baseline_tree(path)?;
                self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
                self.save_baseline(path, &base)?;
                self.baseline.insert(path.to_owned(), base);
                Self::activity(path, "downloaded", node.size);
                Ok(())
            }
            Err(error) => {
                eprintln!("WPS Files On-Demand placeholder creation failed for {path}: {error:#}; downloading normally");
                self.apply_download(path, remote, None)
            }
        }
    }

    /// A clean placeholder received a new remote revision. Replace its identity
    /// and size in place while keeping the file online-only. Any unexpected
    /// local state falls back to a normal verified download.
    fn apply_update_placeholder(&mut self, path: &str, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let node = self.resolve_remote_node(remote, path, "file")?;
        let Some(base) = self.baseline.get(path).cloned() else { return self.apply_download(path, remote, local.get(path)) };
        let Some(le) = local.get(path).cloned() else { return self.apply_download(path, remote, None) };
        let Some(provider) = self.provider.as_ref() else { return self.apply_download(path, remote, Some(&le)) };
        let Some(next) = self.placeholder_identity(path, &node) else { return self.apply_download(path, remote, Some(&le)) };
        let dest = self.w.path(path)?;
        // A dirty placeholder (local edit since the scan) must not be replaced
        // by a download here: abort so the next pass reconciles/ uploads it.
        self.ensure_local_unchanged(path, Some(&le))?;
        let Some(current) = wps_placeholder_at(&dest, path)? else { return self.apply_download(path, remote, Some(&le)) };
        if le.kind != "file" || le.hash != current.hash() || le.size != current.size || current.group_id != base.group_id || current.file_id != base.remote_id {
            return self.apply_download(path, remote, Some(&le));
        }
        self.preserve_upload_revision(path,&base,remote,None)?;
        match provider.update(&dest, &current, &next) {
            Ok(()) => {
                let synthetic = next.entry();
                let mut updated = Baseline::from_parts(&synthetic, &node.as_file(), node.parent_id);
                updated.local_file_key = le.file_key.clone();
                if !base.fsha.is_empty()&&!node.fsha.is_empty()&&base.remote_size==node.size&&base.fsha.eq_ignore_ascii_case(&node.fsha){updated.upload_revision=base.upload_revision.clone();}
                self.remove_baseline_tree(path)?;
                self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
                self.save_baseline(path, &updated)?;
                self.baseline.insert(path.to_owned(), updated);
                Self::activity(path, "downloaded", node.size);
                Ok(())
            }
            Err(error) => {
                eprintln!("WPS placeholder update failed for {path}: {error:#}; downloading normally");
                self.apply_download(path, remote, Some(&le))
            }
        }
    }

    /// The remote file was deleted while our local copy is still the clean
    /// placeholder for that version. Remove it through Cloud Filter so no
    /// hydration or ordinary file deletion is involved.
    fn apply_delete_placeholder(&mut self, path: &str, local: &BTreeMap<String, Entry>) -> Result<()> {
        let Some(base) = self.baseline.get(path).cloned() else { return Ok(()) };
        let le = local.get(path).with_context(|| format!("missing local entry for placeholder delete {path}"))?;
        self.ensure_local_unchanged(path, Some(le))?;
        let dest = self.w.path(path)?;
        if dest.exists() {
            if let Some(provider) = self.provider.as_ref() {
                let Some(current) = wps_placeholder_at(&dest, path)? else {
                    return Err(anyhow!("WPS placeholder changed before removal: {path}"));
                };
                ensure!(current.hash() == le.hash && current.size == le.size, "WPS placeholder changed before removal: {path}");
                provider.remove(&dest, &current)?;
            } else {
                fs::remove_file(&dest)?;
            }
        }
        self.remove_baseline_tree(path)?;
        self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
        Self::activity(path, "removed", base.size);
        Ok(())
    }

    fn apply_conflict(&mut self, path: &str, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let le = local.get(path).with_context(|| format!("conflict planner lost local entry {path}"))?.clone();
        let Some(re) = remote.get(path).cloned() else {
            bail!("conflict planner lost remote entry {path}");
        };
        self.ensure_local_unchanged(path, Some(&le))?;
        if le.kind == "file" && re.kind == "file" {
            let download = self.client.download_to(re.group_id, re.id, &self.w.work)?;
            // Preserve edits made while the remote version was downloading.
            self.ensure_local_unchanged(path, Some(&le))?;
            if download.size == le.size && download.hash == le.hash {
                let mut base = Baseline::from_parts(&le, &re.as_file(), re.parent_id);
                base.upload_revision=self.adopt_observed_upload_revision(path,&le,&re)?;
                self.save_baseline(path, &base)?;
                self.baseline.insert(path.to_owned(), base);
                return Ok(());
            }
            if let Some(base)=self.baseline.get(path){if base.upload_revision.as_ref().is_some_and(|r|r.hash!=le.hash||r.size!=le.size){self.preserve_upload_revision(path,base,remote,Some(&download.hash))?;}}
            self.ensure_local_unchanged(path,Some(&le))?;
            let conflict = self.unique_conflict_path(path, local, remote)?;
            let original = self.w.path(path)?;
            let target = self.w.path(&conflict)?;
            fs::rename(&original, &target).with_context(|| format!("preserve local conflict copy {path}"))?;
            Self::activity(&conflict, "conflict", le.size);
            if self.provider.is_some(){cloud::shell_sync_status(&target,cloud::ShellSyncState::Conflict);}
            let downloaded_size = download.size;
            let expected_hash = download.hash.clone();
            download.file.persist(&original).map_err(|e| anyhow!("install canonical conflict file {path}: {}", e.error))?;
            let local_remote = self.w.inspect(path, None, true)?;
            ensure!(local_remote.kind == "file" && local_remote.hash == expected_hash && local_remote.size == downloaded_size, "conflict file verification failed: {path}");
            self.remove_baseline_tree(path)?;
            self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
            let base = Baseline::from_parts(&local_remote, &re.as_file(), re.parent_id);
            self.save_baseline(path, &base)?;
            self.baseline.insert(path.to_owned(), base);
        } else {
            let conflict = self.unique_conflict_path(path, local, remote)?;
            let original = self.w.path(path)?;
            let target = self.w.path(&conflict)?;
            fs::rename(&original, &target).with_context(|| format!("preserve local conflict copy {path}"))?;
            Self::activity(&conflict, "conflict", le.size);
            if self.provider.is_some(){cloud::shell_sync_status(&target,cloud::ShellSyncState::Conflict);}
            self.remove_baseline_tree(path)?;
            self.baseline.retain(|key, _| key != path && !is_descendant(key, path));
            if re.kind == "dir" {
                fs::create_dir(&original)?;
                let base = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                self.save_baseline(path, &base)?;
                self.baseline.insert(path.to_owned(), base);
                self.materialize_remote_subtree(path, remote)?;
            } else {
                self.apply_download(path, remote, None)?;
            }
        }
        Ok(())
    }

    fn apply_action(&mut self, action: Action, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>,progress:Option<&TransferProgress>,representation_pending:&mut bool) -> Result<()> {
        let action_path = action.path().to_owned();
        let is_update = matches!(&action, Action::UpdateFile { .. });
        match action {
            Action::Conflict { path } => self.apply_conflict(&path, local, remote),
            Action::CreateRemoteDir { path } => {
                let le = local.get(&path).with_context(|| format!("missing local directory {path}"))?;
                ensure!(le.kind == "dir", "local entry is not a directory: {path}");
                let (_, segment) = split_parent(&path);
                let (group_id, parent_id) = self.remote_parent_for(&path, local, remote)?;
                // Reuse an existing same-name directory when WPS reports it.
                if let Some(existing) = remote.values().find(|n| n.kind == "dir" && n.group_id == group_id && n.parent_id == parent_id && !n.is_root && n.path == path && n.remote_name == segment) {
                    let mut base = Baseline::dir(existing.group_id, existing.id, existing.parent_id, &existing.remote_name, existing.mtime, existing.fver);
                    base.local_mtime = le.modified;
                    base.local_file_key = le.file_key.clone();
                    self.save_baseline(&path, &base)?;
                    self.baseline.insert(path, base);
                    return Ok(());
                }
                let created = self.client.create_folder(group_id, parent_id, segment)?;
                let mut created = created;
                created.groupid = group_id;
                created.parentid = parent_id;
                created.ftype = "folder".into();
                if created.fname.is_empty() {
                    created.fname = segment.to_owned();
                }
                let mut base = Baseline::dir(group_id, created.id, parent_id, &created.fname, created.mtime, created.fver);
                base.local_mtime = le.modified;
                base.local_file_key = le.file_key.clone();
                self.save_baseline(&path, &base)?;
                self.baseline.insert(path, base);
                Self::activity(&action_path, "uploaded", 0);
                Ok(())
            }
            Action::CreateLocalDir { path } => {
                let re = self.resolve_remote_node(remote, &path, "dir")?;
                fs::create_dir_all(self.w.path(&path)?)?;
                let base = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                self.save_baseline(&path, &base)?;
                self.baseline.insert(path.clone(), base);
                Self::activity(&path, "downloaded", 0);
                Ok(())
            }
            Action::DeleteRemoteDir { path } | Action::DeleteRemoteFile { path } => {
                let Some(base) = self.baseline.get(&path).cloned() else { return Ok(()) };
                if base.remote_id == 0 || base.group_id == 0 {
                    bail!("refusing to delete protected WPS root {path}");
                }
                // The root container has no baseline entry; root children are
                // protected only from accidental path replacement.
                self.client.delete_node(base.group_id, base.remote_id).with_context(|| format!("delete WPS item {path}"))?;
                self.confirm_remote_deleted(base.group_id, base.parent_id, base.remote_id, &path)?;
                self.remove_baseline_tree(&path)?;
                self.baseline.retain(|key, _| key != &path && !is_descendant(key, &path));
                Self::activity(&path, "removed", base.size);
                Ok(())
            }
            Action::DeleteLocalFile { path } | Action::DeleteLocalDir { path } => {
                let base = self.baseline.get(&path).cloned().with_context(|| format!("missing baseline for local delete {path}"))?;
                let le = local.get(&path).cloned().with_context(|| format!("missing local entry for local delete {path}"))?;
                self.ensure_local_unchanged(&path, Some(&le))?;
                let dest = self.w.path(&path)?;
                let metadata = fs::symlink_metadata(&dest)?;
                if metadata.is_dir() {
                    ensure!(le.kind == "dir", "local path changed type since scan: {path}");
                    ensure!(!metadata.file_type().is_symlink(), "refusing to remove symlinked directory {path}");
                    self.verify_local_subtree(&path, local)?;
                    fs::remove_dir_all(&dest)?;
                } else {
                    ensure!(le.kind == "file", "local path changed type since scan: {path}");
                    ensure!(!metadata.file_type().is_symlink(), "refusing to remove symlinked file {path}");
                    fs::remove_file(&dest)?;
                }
                self.remove_baseline_tree(&path)?;
                self.baseline.retain(|key, _| key != &path && !is_descendant(key, &path));
                Self::activity(&path, "removed", base.size);
                Ok(())
            }
            Action::UploadNew { path } | Action::UpdateFile { path } => {
                let le = local.get(&path).cloned().with_context(|| format!("missing local file {path}"))?;
                ensure!(le.kind == "file", "upload source is not a regular file: {path}");
                let source_path = self.w.path(&path)?;
                // A WPS placeholder (clean or locally edited/dirty) may become a
                // clean placeholder again after its content is uploaded. An
                // ordinary local file uploaded in FOD mode must become one too:
                // otherwise Explorer keeps showing the grey pending-sync icon
                // for a file that is already fully synchronized.
                let was_wps_placeholder = self.provider.is_some() && cloud::is_placeholder(&source_path) && cloud::wps_identity_at(&source_path)?.is_some();
                let (group_id, parent_id, remote_name, existing) = match remote.get(&path) {
                    Some(re) if re.kind == "file" && is_update => (re.group_id, re.parent_id, re.remote_name.clone(), Some(re.clone())),
                    Some(re) if re.kind == "file" => {
                        // Recreate after remote deletion. If a same-name node
                        // still exists (race), use it as the update target.
                        (re.group_id, re.parent_id, re.remote_name.clone(), Some(re.clone()))
                    }
                    _ => {
                        let (group_id, parent_id) = self.remote_parent_for(&path, local, remote)?;
                        let (_, segment) = split_parent(&path);
                        (group_id, parent_id, segment.to_owned(), None)
                    }
                };
                let (temp, actual_hash, actual_sha1, actual_size) = self.snapshot_local(&path, &le)?;
                let upload_revision=self.stage_upload_revision(&path,group_id,parent_id,&remote_name,existing.as_ref(),temp.path(),&actual_hash,actual_size)?;
                let outcome = self.client.upload_file_with_stats_progress(group_id, parent_id, &remote_name, temp.path(), existing.as_ref().map(|n| n.as_file()).as_ref(),progress)
                    .with_context(|| format!("upload {path} to WPS"))?;
                // WPS listings and the baseline describe the stored bytes
                // (compressed/encrypted when transforms are on). The local
                // entry stays plaintext: hash/size below are of the local file.
                let stored_size = outcome.stored_size;
                let stored_sha1 = if outcome.stored_sha1.is_empty() && !self.client.transform_active() { actual_sha1.clone() } else { outcome.stored_sha1.clone() };
                let uploaded = self.find_uploaded(group_id, parent_id, &remote_name, existing.as_ref(), outcome.file.as_ref(), stored_size, &stored_sha1)?;
                self.verify_ambiguous_upload(group_id,parent_id,&remote_name,&uploaded,&actual_hash,actual_size,stored_size,&stored_sha1)?;
                let actual = Entry {
                    kind: "file".into(),
                    hash: actual_hash,
                    size: actual_size,
                    modified: le.modified,
                    file_key: le.file_key.clone(),
                    ..Entry::default()
                };
                self.confirm_upload_revision(&upload_revision,group_id,uploaded.id,uploaded.fver)?;
                let mut base = Baseline::from_parts(&actual, &uploaded, parent_id);
                base.upload_revision=Some(upload_revision);
                base.group_id = group_id;
                if let Some(provider) = self.provider.as_ref() {
                    // The identity describes the local file (plaintext length)
                    // while the remote revision comes from the committed listing.
                    // Do not gate marking on `uploaded.fsize == actual_size`:
                    // that compares stored bytes with local plaintext length and
                    // is not a validity condition for marking an uploaded file.
                    // FOD is disabled while transparent transforms are active;
                    // an ineligible/converted upload is left ordinary below.
                    let next = WpsIdentity::new(&path, group_id, uploaded.id, uploaded.fver, actual_size, uploaded.mtime, &uploaded.fsha);
                    let mark = if next.validate().is_ok() && serde_json::to_vec(&next).is_ok_and(|bytes| bytes.len() <= 4096) {
                        Some(provider.mark(&source_path, &next, &actual))
                    } else {
                        None
                    };
                    let marked = match mark {
                        Some(Ok(())) => true,
                        Some(Err(error)) => {
                            // Remote commit has already been verified; keep a distinct
                            // presentation warning instead of replaying the upload.
                            *representation_pending=true;
                            eprintln!("WPS placeholder mark after upload failed for {path}: {error:#}");
                            false
                        }
                        None => false,
                    };
                    if marked {
                        let synthetic = next.entry();
                        base.hash = synthetic.hash;
                        base.size = synthetic.size;
                        base.local_mtime = synthetic.modified;
                    } else if was_wps_placeholder || cloud::is_placeholder(&source_path) {
                        // Leave an ordinary local file rather than a placeholder
                        // with a stale identity and an ordinary (real-hash) baseline.
                        if let Err(error) = provider.revert_local(&source_path) {
                            *representation_pending=true;
                            eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {error:#}");
                        }
                    }
                }
                self.remove_baseline_tree(&path)?;
                self.baseline.retain(|key, _| key != &path && !is_descendant(key, &path));
                self.save_baseline(&path, &base)?;
                self.baseline.insert(path.clone(), base);
                Self::activity(&path, "uploaded", actual_size);
                Ok(())
            }
            Action::DownloadFile { path } => {
                let expected = local.get(&path);
                self.apply_download_with_progress(&path, remote, expected,progress)
            }
            Action::CreatePlaceholder { path } => self.apply_create_placeholder(&path, remote),
            Action::UpdatePlaceholder { path } => self.apply_update_placeholder(&path, local, remote),
            Action::DeleteLocalPlaceholder { path } => self.apply_delete_placeholder(&path, local),
        }
    }

    /// Deleting is acknowledged asynchronously by WPS. Do not drop the baseline
    /// until a bounded fresh listing shows that the object is really gone.
    fn confirm_remote_deleted(&self, group_id: i64, parent_id: i64, file_id: i64, path: &str) -> Result<()> {
        let mut seen = Vec::new();
        for attempt in 0..6 {
            seen = self.client.list_children(group_id, parent_id)?;
            if !seen.iter().any(|f| f.id == file_id) {
                return Ok(());
            }
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(150 * (attempt as u64 + 1).min(4)));
            }
        }
        bail!("WPS delete of {path} was acknowledged but file {file_id} is still listed under parent {parent_id}");
    }

    /// Retire the old Files-On-Demand gap for existing workspaces: clean files
    /// that were uploaded before uploads produced in-sync placeholders still
    /// have an ordinary local file plus a real-hash baseline. Convert each one
    /// to an in-sync placeholder using the current remote revision, without
    /// uploading or downloading it again. Dirty files are handled by the normal
    /// plan (or skipped here until the next pass); excluded/hidden paths are not
    /// in the baseline; `.pof` and other converted files that cannot be
    /// represented by a WPS placeholder identity stay ordinary.
    fn retrofit_in_sync_placeholders(&mut self, rules: &Rules, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        if self.provider.is_none() || self.client.transform_active() {
            return Ok(());
        }
        let candidates: Vec<(String, Baseline)> = self
            .baseline
            .iter()
            .filter(|(path, base)| base.kind == "file" && self.is_synced_path(rules, path))
            .map(|(path, base)| (path.clone(), base.clone()))
            .collect();
        let mut updated = 0usize;
        for (path, base) in candidates {
            let Some(re) = remote.get(&path) else { continue };
            if re.kind != "file" || !matches_base_remote(&base, re) {
                continue;
            }
            // Derive the identity from the current remote metadata and require
            // the local baseline and remote listing to describe the same bytes.
            let Some(next) = self.placeholder_identity(&path, re) else { continue };
            if next.size != base.size || next.size != re.size {
                continue;
            }
            let target = match self.w.path(&path) {
                Ok(target) => target,
                Err(error) => {
                    eprintln!("WPS in-sync retrofit skipped invalid path {path}: {error:#}");
                    continue;
                }
            };
            let Ok(meta) = fs::symlink_metadata(&target) else { continue };
            if !meta.is_file() || meta.file_type().is_symlink() || cloud::is_placeholder(&target) {
                continue;
            }
            // A clean ordinary file still has its real content hash in the
            // baseline. Reuse the scan cache: unchanged files are not hashed
            // again, while a modified file yields a different hash and is left
            // for the normal upload path instead of being marked in sync.
            let local = match self.w.inspect(&path, Some(&base.local_entry()), false) {
                Ok(local) => local,
                Err(error) => {
                    eprintln!("WPS in-sync retrofit skipped local inspection for {path}: {error:#}");
                    continue;
                }
            };
            if local.kind != "file" || !base.local_matches(&local) {
                continue;
            }
            let result = self
                .provider
                .as_ref()
                .expect("provider checked above")
                .mark(&target, &next, &local);
            match result {
                Ok(()) => {
                    let mut refreshed = base.clone();
                    refreshed.hash = next.hash();
                    refreshed.size = next.size;
                    refreshed.local_mtime = next.modified_nanos();
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        refreshed.local_file_key = model::file_key(&target, &meta);
                    }
                    self.save_baseline(&path, &refreshed)?;
                    self.baseline.insert(path.clone(), refreshed);
                    updated += 1;
                    println!("IN-SYNC RETROFIT {path}");
                }
                Err(error) => {
                    eprintln!("WPS in-sync retrofit failed for {path}: {error:#}");
                    if cloud::is_placeholder(&target) {
                        if let Err(revert) = self.provider.as_ref().expect("provider checked above").revert_local(&target) {
                            eprintln!("WPS in-sync retrofit rollback failed for {path}: {revert:#}");
                        }
                    }
                }
            }
        }
        if updated > 0 {
            println!("IN-SYNC RETROFITTED {updated}");
        }
        Ok(())
    }

    fn remote_parent_for(&self, path: &str, _local: &BTreeMap<String, Entry>, _remote: &BTreeMap<String, RemoteNode>) -> Result<(i64, i64)> {
        let (parent, _) = split_parent(path);
        if parent.is_empty() {
            bail!("WPS path has no root: {path}");
        }
        if let Some(root) = self.roots.iter().find(|r| r.display == parent) {
            return Ok((root.group_id, root.folder_id));
        }
        let base = self.baseline.get(parent).with_context(|| format!("parent directory has no WPS identity yet: {parent} (for {path})"))?;
        ensure!(base.kind == "dir", "WPS parent is not a directory: {parent}");
        Ok((base.group_id, base.remote_id))
    }

    /// Apply Files-On-Demand pin intents for the workspace. Explorer only sets
    /// the pinned/unpinned state; the provider must hydrate pinned files and
    /// dehydrate clean unpinned files itself. One file's failure never aborts
    /// synchronization.
    fn reconcile_pin_states(&mut self) {
        if self.provider.is_none() {
            return;
        }
        match cloud::reconcile_pin_states(&self.w.root) {
            Ok(stats) => {
                let notable = stats.changed() || (stats.errors > 0 && !self.pin_errors_active);
                if notable {
                    let detail = if stats.messages.is_empty() { String::new() } else { format!(" ({})", stats.messages.join("; ")) };
                    eprintln!(
                        "WPS availability reconciliation: hydrated={} dehydrated={} skipped_dirty={} skipped_not_synced={} skipped_excluded={} errors={}{}",
                        stats.hydrated, stats.dehydrated, stats.skipped_dirty, stats.skipped_not_synced, stats.skipped_excluded, stats.errors, detail
                    );
                }
                self.pin_errors_active = stats.errors > 0;
            }
            Err(error) => eprintln!("WPS availability reconciliation failed: {error:#}"),
        }
    }

    /// Run one reconciliation pass and report provider activity to the Shell.
    pub fn sync(&mut self, _force: bool) -> Result<()> {
        if let Some(provider) = &self.provider {
            provider.status(1);
        }
        let result = self.sync_pass();
        if result.is_ok() {
            self.reconcile_pin_states();
        }
        if let Some(provider) = &self.provider {
            provider.status(if result.is_ok() { 0 } else { 2 });
        }
        result
    }

    fn sync_pass(&mut self) -> Result<()> {
        println!("SYNC START");
        self.w.verify()?;
        let rules = Rules::read(&self.w.state)?;
        // Baseline rows for excluded/hidden paths are dropped before planning:
        // excluded cloud items stay untouched and future inclusion starts from
        // a clean local-vs-remote comparison rather than stale metadata.
        self.prune_unsynced_baseline(&rules)?;
        // Always finish a full, consistent snapshot before planning. Paginated
        // listings are terminal-only, so a truncated listing can never be
        // interpreted as remote deletions.
        let mut remote = self.remote_snapshot(&rules).context("enumerate WPS drive")?;
        let mut local = self.scan_local(&rules).context("scan local WPS workspace")?;
        self.reconcile_file_renames(&mut local, &mut remote).context("reconcile WPS renames")?;
        let actions = self.plan(&local, &remote).context("plan WPS actions")?;
        // Only planned data transfers contribute bytes. Directory metadata,
        // placeholder creation and deletes do not invent transfer progress.
        let transformed=self.client.transform_active();
        let mut explorer=ExplorerPlan::new(&self.w.root,actions.iter().filter_map(|action|{
            let path=action.path();
            let (size,direction)=match action{
                Action::UploadNew{..}|Action::UpdateFile{..}=>(if transformed{None}else{Some(local.get(path)?.size)},Direction::Upload),
                Action::DownloadFile{..}=>(if transformed||!Self::placeholder_eligible(path){None}else{Some(remote.get(path)?.size)},Direction::Download),
                _=>return None,
            };
            Some((self.w.path(path).ok()?,(size,direction)))
        }),self.provider.is_some());
        let mut failed: Option<anyhow::Error> = None;
        for action in actions {
            let label = format!("{:?}", action);
            let target=self.w.path(action.path())?;
            let callback=explorer.begin(&target);
            let mut representation_pending=false;
            let result=self.apply_action(action, &local, &remote, callback.as_ref(),&mut representation_pending);
            explorer.finish(&target,result.is_ok());
            // Namespace-only folder changes do not necessarily invoke a
            // Cloud Filter file callback. Refresh the affected view only after
            // the existing action and its baseline have settled.
            if self.provider.is_some(){
                if let Some(state)=cloud::ShellSyncState::after_verified_action(result.is_ok(),representation_pending){
                    if representation_pending{
                        eprintln!("WPS upload committed; Explorer representation pending.");
                    }
                    cloud::shell_sync_status(&target,state);
                    cloud::notify_sync_result(&target);
                }
            }
            match result {
                Ok(()) => {}
                Err(error) => {
                    if self.provider.is_some()&&super::explorer_progress::failure_state(&error)=="permanent-error"{cloud::shell_sync_status(&target,cloud::ShellSyncState::PermanentError);}
                    failed = Some(error.context(format!("WPS sync action {label}")));
                    break;
                }
            }
        }
        if let Some(error) = failed {
            bail!(error);
        }
        self.retrofit_in_sync_placeholders(&rules, &remote)?;
        let (files, bytes): (u64, u64) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CAST(json_extract(data,'$.size') AS INTEGER)),0) FROM wps_base WHERE json_extract(data,'$.kind')='file'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        println!("SYNC SUMMARY {}", serde_json::json!({"files": files, "bytes": bytes}));
        Ok(())
    }

    /// Download every online-only file through the live WPS provider, then
    /// disconnect Cloud Filter and remove the sync-root registration. Local
    /// files and edits are preserved. When the root is no longer registered
    /// this is a no-op; it never guesses a foreign sync root.
    pub fn detach(&mut self) -> Result<()> {
        let reject=crate::pause_hydration::Controller::initial(self.pause_hydration,&self.w.state)?;
        self.detach_with_pause_hydration(reject)
    }
    fn detach_with_pause_hydration(&mut self,reject:bool)->Result<()> {
        let root = self.w.root.clone();
        if self.provider.is_none() && !cloud::owned_root(&root)? {
            bail!("Cloud Filter is not connected");
        }
        if self.provider.is_none() {
            self.provider = Some(WpsCloud::start_with_pause_hydration(&root,self.client.clone(),reject).context("connect WPS Files On-Demand provider for detach")?);
        }
        self.provider.as_ref().expect("provider connected").set_pause_hydration_reject(reject)?;
        let hydrated = cloud::hydrate_tree(&root);
        // Never disconnect a provider on an expected rejected download; keep
        // placeholders and the active paused connection usable.
        let hydrated=if reject{hydrated.context("Could not download files while pause hydration is rejected; resume syncing before detaching")?;Ok(())}else{hydrated};
        let mut provider = self.provider.take().expect("provider connected");
        let disconnected = provider.disconnect();
        drop(provider);
        hydrated.context("download online-only WPS files before detaching")?;
        disconnected.context("disconnect WPS Cloud Filter provider")?;
        cloud::revert_tree(&root, false).context("restore local WPS files")?;
        cloud::ensure_plain_tree(&root)?;
        cloud::unregister(&root).context("remove CloudSync sync root registration")?;
        Ok(())
    }

    pub fn run(&mut self, interval: Duration) -> Result<()> {
        ensure!(!interval.is_zero(), "invalid interval");
        let mut consecutive_errors = 0u32;
        let mut startup_succeeded=false;
        let mut paused = false;
        let mut hydration=crate::pause_hydration::Controller::new(self.pause_hydration);
        let detach = self.w.state.join("detach.request");
        let pause = self.w.state.join("pause.request");
        let selected_groups: BTreeSet<i64> = self.roots.iter().map(|r| r.group_id).collect();
        // WPS's native change status is only a wake-up hint; the full v5 listing
        // remains authoritative. Poll no faster than every 5s or slower than 15s.
        let event_poll = interval.min(Duration::from_secs(15)).max(Duration::from_secs(5));
        let mut event_cursor: Option<BTreeMap<i64, i64>> = None;
        let mut events_warned = false;
        loop {
            let stop = self.w.state.join("stop.request");
            if stop.exists() {
                fs::remove_file(&stop)?;
                return Ok(());
            }
            let observation=hydration.refresh(&self.w.state,self.provider.is_some(),|reject|match &self.provider{Some(c)=>c.set_pause_hydration_reject(reject),None=>Ok(())})?;
            crate::pause_hydration::announce(observation,&mut paused);
            if detach.exists() {
                let _ = fs::remove_file(&detach);
                println!("DETACH START");
                match self.detach_with_pause_hydration(observation.reject_new_fetch) {
                    Ok(()) => {
                        println!("DETACH OK");
                        return Ok(());
                    }
                    Err(error) => {
                        eprintln!("DETACH ERROR: {error:#}");
                        if !observation.reject_new_fetch||self.provider.is_none(){return Err(error);}
                    }
                }
            }
            let mut synced = false;
            if !paused {
                match self.sync(false) {
                    Ok(()) => {
                        consecutive_errors = 0;
                        synced = true;
                        startup_succeeded=true;
                        println!("SYNC OK");
                    }
                    Err(error) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        event_cursor = None;
                        if !startup_succeeded{
                            let fault=super::startup::retry_failure(&error);
                            println!("SYNC STATUS {}\nSYNC ERROR {fault}",serde_json::json!({"state":super::explorer_progress::failure_state(&error)}));
                        }else{
                            println!("SYNC STATUS {}\nSYNC ERROR {error:#}",serde_json::json!({"state":super::explorer_progress::failure_state(&error)}));
                        }
                    }
                }
            }
            if synced {
                // Seed/refresh the event cursor only after a complete, successful
                // listing pass. Missing private groups or endpoint errors fall
                // back to ordinary interval polling.
                match self.client.latest_group_events() {
                    Ok(latest) if selected_groups.iter().all(|group| latest.contains_key(group)) => {
                        event_cursor = Some(latest.into_iter().filter(|(group, _)| selected_groups.contains(group)).collect());
                        events_warned = false;
                    }
                    Ok(_) => event_cursor = None,
                    Err(error) => {
                        event_cursor = None;
                        if !events_warned {
                            eprintln!("WPS native change notifications unavailable ({error:#}); using interval polling only");
                            events_warned = true;
                        }
                    }
                }
            }
            let retry_factor = 1u64 << consecutive_errors.min(4);
            let wait = interval.min(Duration::from_secs(3600)).saturating_mul(retry_factor as u32);
            let deadline = Instant::now() + wait;
            let mut next_event_poll = Instant::now() + event_poll;
            let mut next_pin_reconcile = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline
                && !self.w.state.join("stop.request").exists()
                && !self.w.state.join("sync.request").exists()
                && !detach.exists()
            {
                // Explorer "Always keep on this device" / "Free up space" only
                // changes pin state; reconcile while sync is paused only when
                // new hydration is allowed. Durable pin intent remains pending.
                if Instant::now() >= next_pin_reconcile {
                    next_pin_reconcile = Instant::now() + Duration::from_secs(1);
                    let pin_observation=hydration.refresh(&self.w.state,self.provider.is_some(),|reject|match &self.provider{Some(c)=>c.set_pause_hydration_reject(reject),None=>Ok(())})?;
                    if pin_observation.paused != paused { break; }
                    if !pin_observation.reject_new_fetch { self.reconcile_pin_states(); }
                }
                if let Some(cursor) = event_cursor.as_mut() {
                    if Instant::now() >= next_event_poll && matches!(crate::client::pause_active(&pause), Ok(false)) {
                        next_event_poll = Instant::now() + event_poll;
                        match self.client.latest_group_events() {
                            Ok(latest) => {
                                let changed = selected_groups.iter().any(|group| latest.get(group).is_some_and(|event| cursor.get(group) != Some(event)));
                                if changed {
                                    break;
                                }
                            }
                            Err(error) => {
                                event_cursor = None;
                                if !events_warned {
                                    eprintln!("WPS native change notifications unavailable ({error:#}); using interval polling only");
                                    events_warned = true;
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            let _ = fs::remove_file(self.w.state.join("sync.request"));
        }
    }
}


/// One selected, verified WPS workspace file. This desktop-only path entry
/// uses the same account / folder selection and transform bindings as sync;
/// it never accepts an arbitrary remote object id.
pub struct WpsPathHistory {
    client: WpsClient,
    group: i64,
    file: i64,
    selection: String,
}

fn verify_history_local_path(path: &Path, allow_cloud: bool) -> Result<()> {
    ensure!(path.is_absolute(), "Choose an absolute local file path");
    for item in path.ancestors().filter(|p| p.file_name().is_some()) {
        let metadata=fs::symlink_metadata(item)?;
        ensure!(!metadata.file_type().is_symlink(), "Symbolic links are not supported for file history");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const REPARSE_POINT:u32=0x400;
            ensure!(
                metadata.file_attributes() & REPARSE_POINT == 0
                    || (allow_cloud && cloud::is_placeholder(item)),
                "Unrecognized reparse point in file history path"
            );
        }
        #[cfg(not(windows))]
        let _=allow_cloud;
    }
    Ok(())
}

impl WpsPathHistory {
    pub fn open(config: &Config, profile: &str, path: &Path) -> Result<Self> {
        ensure!(config.backend == "wps", "WPS history requires backend 'wps'");
        verify_history_local_path(path,true)?;
        let registration = crate::workspaces::Registry::user()?.select(path)?;
        ensure!(
            registration.workspace.profile == profile
                && registration.workspace.mode == "wps"
                && !registration.excluded,
            "Select a synchronized WPS file in this workspace"
        );
        let root = &registration.workspace.root;
        let state = &registration.workspace.state;
        ensure!(root.join(model::WORK).is_dir(), "WPS workspace metadata is unavailable");
        let w = Workspace::open_shared(root, state)?;
        ensure!(
            model::file_key(root, &fs::symlink_metadata(root)?) == registration.workspace.root_id()
                && model::file_key(state, &fs::symlink_metadata(state)?) == registration.workspace.state_id(),
            "workspace or index replaced"
        );
        let selected = w.path(&registration.relative)?;
        let local = if cloud::is_placeholder(&selected) {
            // Never hydrate an online-only file in order to show its history.
            cloud::placeholder_at(&selected, &registration.relative)?
                .context("No synchronized WPS version is available for this file yet")?
        } else {
            ensure!(fs::symlink_metadata(&selected)?.is_file(), "Select a synchronized WPS file in this workspace");
            w.inspect(&registration.relative, None, true)?
        };
        let history_db=state.join("wps-sync.db"); ensure!(history_db.is_file(),"No synchronized WPS version is available for this file yet");verify_history_local_path(&history_db,false)?;let db = Connection::open_with_flags(
            &history_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(3))?;
        let data: String = db.query_row(
            "SELECT data FROM wps_base WHERE path=?1",
            [&registration.relative],
            |r| r.get(0),
        ).optional()?.context("No synchronized WPS version is available for this file yet")?;
        let row: Baseline = serde_json::from_str(&data)?;
        let placeholder_matches = local.size == row.remote_size
            && row.fsha.len() <= 512
            && WpsIdentity::synthetic_hash(row.group_id,row.remote_id,row.fver,row.remote_size,&row.fsha) == local.hash;
        ensure!(
            row.kind == "file" && local.kind == "file" && row.group_id > 0 && row.remote_id > 0
                && (row.local_matches(&local) || placeholder_matches),
            "No synchronized WPS version is available for this file yet"
        );
        let binding: String = db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        let transform: Option<String> = db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0)).optional()?;
        drop(db);

        // Authenticate using the existing configured application's normal client,
        // then verify the same non-secret account/scope binding as WpsSync.
        let options = Options::from_config(config)?;
        let client = WpsClient::from_config(config, Some(state))?;
        let info = client.authenticate().context("sign in to WPS")?;
        let spaces = client.list_spaces().context("list WPS spaces")?;
        let roots = resolve_roots(config, &options, &spaces, &client)?;
        ensure!(!roots.is_empty() && scope_binding(&info, &options, &roots)? == binding,
            "WPS sync state belongs to a different account or folder selection; use a new index directory or the original selection");
        let current_transform = client.transform_fingerprint().unwrap_or_else(|| "off".to_owned());
        ensure!(transform.as_deref().unwrap_or("off") == current_transform,
            "WPS transparent transform configuration changed for this workspace; restore the original transform settings or use a new index directory");
        let selected_binding = model::digest(&serde_json::to_vec(&(
            &binding, profile, registration.workspace.root_id(), registration.workspace.state_id(),
            &registration.relative, row.group_id, row.remote_id,
        ))?);
        Ok(Self {client, group:row.group_id, file:row.remote_id, selection:selected_binding})
    }

    pub fn list(&self) -> Result<serde_json::Value> {
        let histories = self.client.list_histories(self.group, self.file, 0, 50)?;
        ensure!(histories.iter().all(|h| (h.groupid == 0 || h.groupid == self.group)
            && (h.fileid == 0 || h.fileid == self.file)), "WPS history identity mismatch");
        let versions: Vec<_> = histories.into_iter().filter(|h| h.id >= 0 && h.fsize >= 0).map(|h| {
            serde_json::json!({
                "id": h.id.to_string(), "version": h.fver, "size": h.fsize,
                "time": h.mtime, "current": h.id == 0
            })
        }).collect();
        Ok(serde_json::json!({"selection": self.selection,"versions":versions}))
    }

    pub fn download_copy(&self, expected: &str, version: i64, output: &Path) -> Result<()> {
        ensure!(expected == self.selection && version > 0, "The selected WPS file or version changed; open its history again");
        ensure!(!output.exists(), "Choose a new filename to preserve existing data.");
        let output_parent=output.parent().context("Choose an existing folder outside synchronized workspaces")?;verify_history_local_path(output_parent,false)?;let parent=output_parent.canonicalize()?;
        let name=output.file_name().and_then(|p|p.to_str()).context("Choose a new filename to preserve existing data.")?;ensure!(model::valid_path(name),"Choose a new filename to preserve existing data.");let candidate=parent.join(name);
        for registration in crate::workspaces::Registry::user()?.list()? {
            // The download is a distinct local copy, not an implicit new upload
            // or a change to any current synced file or index.
            let folded = |p: &Path| -> PathBuf {
                #[cfg(windows)]
                { PathBuf::from(p.to_string_lossy().to_lowercase()) }
                #[cfg(not(windows))]
                { p.to_path_buf() }
            };
            ensure!(!folded(&candidate).starts_with(folded(&registration.root))
                && !folded(&candidate).starts_with(folded(&registration.state)),
                "Choose an existing folder outside synchronized workspaces");
        }
        self.client.download_history_to(self.group,self.file,version,&candidate)?;
        Ok(())
    }
}


/// Restore and unregister a WPS Files-On-Demand root without a running WPS
/// agent. This connects a temporary Cloud Filter provider backed by the
/// configured WPS client to hydrate online-only files, then reverts every
/// placeholder and removes the registration. If the root is already plain the
/// command succeeds; foreign/unregistered reparse points still fail explicitly.
pub fn detach(root: &Path, state: &Path, config: &Config) -> Result<()> {
    ensure!(config.backend == "wps", "WPS detach requires a storage configuration with backend 'wps'");
    #[cfg(not(windows))]
    {
        let _ = (root, state, config);
        anyhow::bail!("WPS Files On-Demand requires Windows");
    }
    #[cfg(windows)]
    {
        let root = root.canonicalize().context("open WPS sync root")?;
        ensure!(root.is_dir(), "WPS sync root must be a directory");
        if !cloud::owned_root(&root)? {
            cloud::ensure_plain_tree(&root)?;
            return Ok(());
        }
        let client = Arc::new(WpsClient::from_config(config, Some(state))?);
        let mut provider = WpsCloud::start(&root, client).context("connect WPS Files On-Demand provider for detach")?;
        let hydrated = cloud::hydrate_tree(&root);
        let disconnected = provider.disconnect();
        drop(provider);
        hydrated.context("download online-only WPS files before detaching")?;
        disconnected.context("disconnect WPS Cloud Filter provider")?;
        cloud::revert_tree(&root, false).context("restore local WPS files")?;
        cloud::ensure_plain_tree(&root)?;
        cloud::unregister(&root).context("remove CloudSync sync root registration")?;
        Ok(())
    }
}

fn resolve_roots(config: &Config, options: &Options, spaces: &[WpsSpace], client: &WpsClient) -> Result<Vec<Root>> {
    let mut roots = Vec::new();
    if options.scope == "drive" {
        for space in spaces {
            roots.push(Root {
                display: safe_segment(&space.name, space.group_id),
                group_id: space.group_id,
                folder_id: 0,
            });
        }
        // Persist the pinned selection for diagnostics and change detection.
        let _ = config;
    } else {
        for (group_id, folder_id) in super::parse_folders(&options.folders)? {
            if folder_id == 0 {
                let space = spaces.iter().find(|s| s.group_id == group_id).ok_or_else(||super::startup::explicit(super::startup::Stage::Scope,super::startup::Code::ScopeUnavailable))?;
                roots.push(Root { display: safe_segment(&space.name, group_id), group_id, folder_id });
            } else {
                let folder = client.resolve_folder(group_id, folder_id)?;
                roots.push(Root { display: safe_segment(&folder.name, folder_id), group_id: folder.group_id, folder_id });
            }
        }
    }
    Ok(roots)
}

fn matches_base_remote(base: &Baseline, node: &RemoteNode) -> bool {
    base.kind == node.kind
        && base.group_id == node.group_id
        && base.remote_id == node.id
        && base.fver == node.fver
        && base.remote_mtime == node.mtime
        && base.remote_size == node.size
        && base.fsha == node.fsha
}

fn is_descendant(path: &str, prefix: &str) -> bool {
    path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn is_root(roots: &[String], path: &str) -> bool {
    roots.iter().any(|root| root == path)
}

fn split_parent(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(index) if index > 0 => (&name[..index], &name[index..]),
        _ => (name, ""),
    }
}

fn escape_like(value: &str) -> String {
    value.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = 0;
    for (index, ch) in value.char_indices() {
        if index + ch.len_utf8() > max_bytes {
            break;
        }
        end = index + ch.len_utf8();
    }
    value[..end].trim_end().to_owned()
}

/// Convert a WPS display name into a safe Windows filename component. WPS may
/// allow characters that Windows cannot store; such characters are replaced
/// with `_`. The actual remote name is preserved separately in the baseline.
fn safe_segment(name: &str, id: i64) -> String {
    let mut out = String::new();
    for ch in name.trim().chars() {
        let mapped = if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') { '_' } else { ch };
        out.push(mapped);
    }
    let mut out = out.trim().trim_end_matches('.').trim().to_owned();
    if out.is_empty() {
        out = format!("WPS item {id}");
    }
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit();
    if reserved {
        out.insert(0, '_');
    }
    truncate_utf8(out.trim_end_matches([' ', '.']), 170)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_transform_fingerprint_does_not_relabel_existing_upload_history(){
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);").unwrap();
        assert!(!missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute("INSERT INTO wps_base VALUES('ordinary','synthetic')",[]).unwrap();
        assert!(!missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute("DELETE FROM wps_base",[]).unwrap();
        db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,confirmed_id INTEGER,confirmed_ver INTEGER);").unwrap();
        assert!(!missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute("INSERT INTO wps_upload_revision VALUES('pending',NULL,NULL)",[]).unwrap();
        assert!(missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute("UPDATE wps_upload_revision SET confirmed_id=1,confirmed_ver=2",[]).unwrap();
        assert!(missing_transform_fingerprint_has_history(&db).unwrap());
        assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        db.execute_batch("DROP TABLE wps_upload_revision; CREATE TABLE WPS_Upload_Revision(id TEXT PRIMARY KEY);").unwrap();
        assert!(!missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute("INSERT INTO WPS_Upload_Revision VALUES('synthetic-case-variant')",[]).unwrap();
        assert!(missing_transform_fingerprint_has_history(&db).unwrap());
        db.execute_batch("DROP TABLE wps_upload_revision; CREATE VIEW wps_upload_revision AS SELECT 1 AS id;").unwrap();
        assert!(missing_transform_fingerprint_has_history(&db).unwrap());
    }

    #[test]
    fn segments_are_safe_and_stable() {
        assert_eq!(safe_segment("normal.txt", 1), "normal.txt");
        assert_eq!(safe_segment("a/b:c?.txt", 2), "a_b_c_.txt");
        assert_eq!(safe_segment("CON", 3), "_CON");
        assert_eq!(safe_segment("  report.  ", 4), "report");
        assert_eq!(safe_segment(" ", 5), "WPS item 5");
        let long = "文".repeat(100);
        assert!(safe_segment(&long, 6).len() <= 170);
        assert!(model::valid_path(&safe_segment("foo/bar", 7)));
    }

    #[test]
    fn option_validation_bounds_polling_and_requires_folders() {
        let mut options = BTreeMap::new();
        options.insert("scope".into(), "folders".into());
        options.insert("folders".into(), "".into());
        let config = Config { backend: "wps".into(), options: options.clone(), credentials: BTreeMap::new() };
        assert!(Options::from_config(&config).is_err());
        options.insert("folders".into(), "2438391622:401509158112".into());
        let parsed = Options::from_config(&Config { backend: "wps".into(), options: options.clone(), credentials: BTreeMap::new() }).unwrap();
        assert_eq!(parsed.check_seconds, 60);
        assert!(parsed.delete_remote && parsed.delete_local);
        options.insert("check_seconds".into(), "2".into());
        assert!(Options::from_config(&Config { backend: "wps".into(), options, credentials: BTreeMap::new() }).is_err());
    }

    #[test]
    fn option_rejects_unimplemented_deletion_modes_before_legacy_default() {
        for mode_key in ["delete_remote_mode", "delete_local_mode"] {
            for mode in ["recycle", "off", "permanent", "unknown", ""] {
                for legacy in [None, Some("false"), Some("true")] {
                    let mut options = BTreeMap::new();
                    options.insert(mode_key.into(), mode.into());
                    if let Some(value) = legacy {
                        options.insert("delete_remote".into(), value.into());
                        options.insert("delete_local".into(), value.into());
                    }
                    let config = Config { backend: "wps".into(), options, credentials: BTreeMap::new() };
                    let err = Options::from_config(&config).err().expect("unimplemented mode must be rejected");
                    assert!(err.to_string().contains("WPS deletion policy is unsupported by this version"));
                }
            }
        }
        for (remote, local, expected_remote, expected_local) in [("false", "true", false, true), ("true", "false", true, false)] {
            let mut options = BTreeMap::new();
            options.insert("delete_remote".into(), remote.into());
            options.insert("delete_local".into(), local.into());
            let parsed = Options::from_config(&Config { backend: "wps".into(), options, credentials: BTreeMap::new() }).unwrap();
            assert_eq!((parsed.delete_remote, parsed.delete_local), (expected_remote, expected_local));
        }
        let parsed = Options::from_config(&Config { backend: "wps".into(), options: BTreeMap::new(), credentials: BTreeMap::new() }).unwrap();
        assert!(parsed.delete_remote && parsed.delete_local);
    }

    #[test]
    fn baseline_compares_local_content_not_mtime_and_remote_revision() {
        let local = Entry { kind: "file".into(), hash: model::digest(b"x"), size: 1, modified: 10, file_key: "k".into(), ..Entry::default() };
        let file = WpsFile { id: 7, groupid: 3, parentid: 0, fname: "x".into(), fsize: 1, ftype: "file".into(), mtime: 100, fver: 2, fsha: "abc".into(), ..WpsFile::default() };
        let base = Baseline::from_parts(&local, &file, 0);
        let mut touched = local.clone();
        touched.modified = 11;
        assert!(base.local_matches(&touched));
        let node = RemoteNode { path: "T/x".into(), group_id: 3, id: 7, parent_id: 0, kind: "file".into(), remote_name: "x".into(), size: 1, mtime: 100, fver: 2, fsha: "abc".into(), is_root: false };
        assert!(matches_base_remote(&base, &node));
        let mut changed = node.clone();
        changed.fver = 3;
        assert!(!matches_base_remote(&base, &changed));
    }
}
