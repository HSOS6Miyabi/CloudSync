//! Three-way reconciliation. The previous cursor is kept until all effects
//! have confirmed receipts. Replays after interrupted publication compare
//! independently created files by their bytes before considering a conflict.
use super::{
    local::{Entry, Local},
    state::{State, TOKEN_CACHE},
    Drive, Item,
};
use cloudsync_base::{
    content_key_check::{self, EncryptedFiles, KeyGate},
    storage_config::Config,
    storage_transforms::LogicalDownloadWriter,
    sync_protocol::{self, ItemKind},
    sync_decision::{Choice, Item as ReviewItem, MissingChoice, Review},
    sync_runtime::{
        classify_missing_side, ControlFiles, MissingSideAction, RetryBackoff, ThreeWayDeletePolicy,
    },
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

type Remote = BTreeMap<String, Item>;
type Files = BTreeMap<String, Entry>;

pub struct Sync {
    state: State,
    drive: Drive,
    local: Local,
    transforms: Option<cloudsync_base::storage_transforms::WorkspaceTransforms>,
    reloader: cloudsync_base::storage_transforms::TransformReloader,
    badges: cloudsync_base::storage_transforms::ExplorerBadgeCache,
    badges_dirty: bool,
    active_reconcile_paths: BTreeSet<String>,
    active_reconcile_jobs: Vec<cloudsync_base::storage_transforms::ReconcileJob>,
    delete_local: bool,
    delete_remote: bool,
    key_gate: KeyGate,
    empty_file_guard: cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
}

/// OneDrive side of the shared encryption key check. The items are needed only
/// when stored files have to prove the key.
struct Stored<'a> {
    state: &'a State,
    drive: &'a Drive,
    items: std::cell::OnceCell<Remote>,
}

impl Stored<'_> {
    fn items(&self) -> Result<&Remote> {
        if let Some(items) = self.items.get() {
            return Ok(items);
        }
        let paths = match &self.state.snapshot {
            Some(snapshot) => snapshot.paths(&self.drive.root_id)?,
            None => {
                // A failed pass drops the snapshot, so list the files again.
                let mut snapshot = self.drive.delta(None)?;
                snapshot.map_file_names(None)?;
                snapshot.paths(&self.drive.root_id)?
            }
        };
        Ok(self.items.get_or_init(|| paths))
    }

    fn paths(&self) -> impl Iterator<Item = &String> + '_ {
        self.state.baseline.iter().filter(|(_, entry)| {
            !entry.folder && entry.stored_codec.as_deref().is_some_and(|codec| codec.contains("crypt"))
        }).map(|(path, _)| path)
    }
}

impl EncryptedFiles for Stored<'_> {
    fn count(&self) -> Result<usize> {
        Ok(self.paths().count())
    }

    fn each(&self, visit: &mut dyn FnMut(&str, i64) -> Result<()>) -> Result<()> {
        let items = self.items()?;
        for path in self.paths() {
            visit(path, items.get(path).map_or(0, |item| item.modified))?;
        }
        Ok(())
    }

    fn read_start(&self, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let Some(known) = self.items()?.get(path) else { return Ok(None) };
        let Some(item) = self.drive.get(&known.id)?.filter(|item| !item.folder) else { return Ok(None) };
        let len = item.size.min(limit);
        let mut bytes = Vec::with_capacity(len as usize);
        self.drive.download(&item, 0, len, &mut bytes)?;
        Ok(Some(bytes))
    }
}

fn upload_file(
    disk: &Local,
    drive: &Drive,
    remote: &Remote,
    _work: &Path,
    transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    path: &str,
    entry: &Entry,
) -> Result<(Item, Option<String>, Option<u64>)> {
    let mut file = disk.stage(path, entry)?;
    let mut stored_codec = None;
    let mut stored_size = None;
    let mut progress_size = entry.size;
    if let Some(tx) = transforms {
        if tx.active_for_path(path)? {
            if let Some((held, digest)) = file.stable() {
                if let Some((wire, size, codec)) = tx.stream_upload_for_path(path, held.clone(), digest)? {
                    file = super::upload::UploadSource::from_stream(wire, Some(held));
                    stored_codec = Some(codec.to_string());
                    stored_size = Some(size);
                    progress_size = size;
                }
            } else if let Some(bytes) = file.projection() {
                // Generated link text is bounded and stays in memory.
                if let Some((encoded, codec)) = tx.encode_generated_for_path(path, bytes)? {
                    let size = encoded.len() as u64;
                    file = super::upload::UploadSource::from_projection(bytes::Bytes::from(encoded));
                    stored_codec = Some(codec.to_string());
                    stored_size = Some(size);
                    progress_size = size;
                }
            } else { anyhow::bail!("OneDrive upload has no qualified transform source"); }
        }
    }
    let mut progress = cloudsync_base::transfer::FileProgress::start(
        disk.root_path(), path, true, progress_size, Some(&entry.local_id),
    );
    let name = match remote.get(path) {
        Some(item)=>std::borrow::Cow::Borrowed(item.name.as_str()),
        None=>cloudsync_base::extension_rules::plain_file(split(path).1)?,
    };
    let item = drive.upload_observed(
        parent_id(drive, remote, path)?, &name, remote.get(path), &mut file,
        &mut |position| progress.position(position),
    ).with_context(|| format!("upload {path}"))?;
    // The native held source was verified at final commit and receipt. Only
    // generated projections lack a held on-disk payload identity.
    if file.projection().is_some() { disk.verify_file(path, entry)?; }
    progress.complete();
    Ok((item, stored_codec, stored_size))
}

fn non_plain_codec(recorded_codec: Option<&str>) -> bool {
    recorded_codec.is_some_and(|c| !c.is_empty() && c != "plain")
}

/// Writes the decoded file to `out`, an unpublished stage or a digest, while it
/// downloads. No other copy of it exists. An error means `out` must be dropped.
fn download_decoded_to_writer(
    drive: &Drive,
    transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    recorded_codec: Option<&str>,
    local_path: Option<&Path>,
    path: &str,
    item: &Item,
    out: &mut impl std::io::Write,
) -> Result<(Option<String>, Option<u64>)> {
    let mut writer = LogicalDownloadWriter::new(transforms, recorded_codec, local_path, path, item.size, out)?;
    drive.download(item, 0, item.size, &mut writer)?;
    let detected = writer.finish()?;
    Ok(if detected == "plain" { (None, None) } else { (Some(detected.to_owned()), Some(item.size)) })
}

fn receive_file(
    disk: &Local,
    drive: &Drive,
    transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    recorded_codec: Option<&str>,
    path: &str,
    old: Option<&Entry>,
    item: &Item,
) -> Result<Entry> {
    let local_path = disk.root_path().join(path);
    let mut progress = cloudsync_base::transfer::FileProgress::start(
        disk.root_path(), path, false, item.size, old.map(|e| e.local_id.as_str()),
    );
    let mut meta = (None, None);
    let mut received = disk.receive(path, old, (item.modified != 0).then_some(item.modified),
        |out| {
            let mut writer = progress.writer(out);
            meta = download_decoded_to_writer(drive, transforms, recorded_codec, Some(&local_path), path, item, &mut writer)?;
            Ok(())
        },
    ).with_context(|| format!("download {path}"))?;
    received.stored_codec = meta.0;
    received.stored_size = meta.1;
    progress.complete();
    Ok(received)
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn same_content(old: &Item, current: &Item) -> bool {
    old.id == current.id
        && old.size == current.size
        && (old.etag == current.etag || old.ctag.is_some() && old.ctag == current.ctag)
}

fn parent_id<'a>(drive: &'a Drive, remote: &'a Remote, path: &str) -> Result<&'a str> {
    let (parent, _) = split(path);
    if parent.is_empty() {
        return Ok(&drive.root_id);
    }
    Ok(&remote
        .get(parent)
        .filter(|p| p.folder)
        .context("missing OneDrive parent")?
        .id)
}

fn check_paths(local: &Files, remote: &Remote, baseline: &Files) -> Result<()> {
    let mut seen = HashMap::new();
    for (path, folder) in local
        .iter()
        .map(|(p, l)| (p, l.folder))
        .chain(remote.iter().map(|(p, r)| (p, r.folder)))
    {
        ensure!(cloudsync_base::model::valid_path(path), "invalid OneDrive path");
        if let Some((previous, was_dir)) = seen.insert(path.to_lowercase(), (path, folder)) {
            ensure!(
                previous == path,
                "OneDrive case collision: {previous}, {path}"
            );
            ensure!(
                was_dir == folder,
                "OneDrive file/directory conflict: {path}"
            );
        }
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == folder),
            "OneDrive file type changed: {path}"
        );
    }
    Ok(())
}

/// Pre-move path validation: strictly enforces per-side case uniqueness and
/// type consistency while allowing a verified single-file case-only rename
/// (same remote ID or same local file identity) to converge in the move phase.
fn check_paths_pre_moves(
    local: &Files,
    remote: &Remote,
    baseline: &Files,
    old: &Remote,
    resync_upload: bool,
) -> Result<()> {
    let mut local_lower = HashMap::new();
    for (path, entry) in local {
        ensure!(cloudsync_base::model::valid_path(path), "invalid OneDrive path");
        ensure!(
            local_lower.insert(path.to_lowercase(), path).is_none(),
            "OneDrive local case collision: {path}"
        );
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == entry.folder),
            "OneDrive file type changed: {path}"
        );
    }
    let mut remote_lower = HashSet::new();
    for (path, item) in remote {
        ensure!(cloudsync_base::model::valid_path(path), "invalid OneDrive path");
        ensure!(
            remote_lower.insert(path.to_lowercase()),
            "OneDrive remote case collision: {path}"
        );
        ensure!(
            baseline.get(path).is_none_or(|b| b.folder == item.folder),
            "OneDrive file type changed: {path}"
        );
        if let Some(&lp) = local_lower.get(&path.to_lowercase()) {
            let le = &local[lp];
            ensure!(
                le.folder == item.folder,
                "OneDrive file/directory conflict: {path}"
            );
            if lp != path {
                let remote_case_rename = !le.folder
                    && !remote.contains_key(lp)
                    && old.get(lp).is_some_and(|o| o.id == item.id);
                let local_case_rename = !resync_upload
                    && !le.folder
                    && !local.contains_key(path)
                    && baseline
                        .get(path)
                        .is_some_and(|b| b.local_id == le.local_id && *b == *le)
                    && old
                        .get(path)
                        .is_some_and(|o| o.id == item.id && o.etag == item.etag);
                ensure!(
                    remote_case_rename || local_case_rename,
                    "OneDrive case collision: {lp}, {path}"
                );
            }
        }
    }
    Ok(())
}

impl Sync {
    pub fn open(root: &Path, state: &Path, config: &Config, initialize: bool) -> Result<Self> {
        Self::open_with_storage(root, state, config, None, initialize)
    }

    pub fn open_with_storage(
        root: &Path,
        state: &Path,
        config: &Config,
        storage_path: Option<&Path>,
        initialize: bool,
    ) -> Result<Self> {
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        let transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            storage_path,
            &config.backend,
            &config.options,
            &config.credentials,
        )?;
        let mut sync = Self::with_drive_and_transforms(root, state, Drive::open(config)?, transforms, initialize)?;
        if let Some(p) = storage_path {
            sync.set_storage_config_path(p.to_path_buf());
        }
        Ok(sync)
    }

    pub fn with_drive(root: &Path, state: &Path, drive: Drive, initialize: bool) -> Result<Self> {
        Self::with_drive_and_transforms(root, state, drive, None, initialize)
    }

    pub(crate) fn with_drive_and_transforms(
        root: &Path,
        state: &Path,
        drive: Drive,
        transforms: Option<cloudsync_base::storage_transforms::WorkspaceTransforms>,
        initialize: bool,
    ) -> Result<Self> {
        let state = State::open(root, state, &drive, initialize)?;
        Self::from_owned_state(state,drive,transforms)
    }
    /// Registered startup consumes the exact owner acquired by the common
    /// family gate. A verified existing family cannot initialize a new index.
    pub fn with_owned_drive(
        workspace:cloudsync_base::model::Workspace,
        verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,
        config:&Config,drive:Drive,initialize:bool,
    )->Result<Self>{
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        verified.require_cloudsync()?;
        verified.verify_workspace(&workspace,config)?;
        ensure!(initialize==verified.was_fresh_enrollment(),"OneDrive index initialize requires actual fresh family enrollment");
        drive.verify_family_destination(config)?;
        let state=State::open_owned(workspace,&drive,initialize)?;
        Self::from_owned_state(state,drive,None)
    }
    fn from_owned_state(state:State,drive:Drive,transforms:Option<cloudsync_base::storage_transforms::WorkspaceTransforms>)->Result<Self>{
        drive.attach_token_cache(state.workspace.state.join(TOKEN_CACHE));
        let local = Local::open(&state.workspace.root)?;
        let reloader = cloudsync_base::storage_transforms::TransformReloader::new(state.workspace.state.clone(), None);
        Ok(Self {
            state,
            drive,
            local,
            reloader,
            badges: cloudsync_base::storage_transforms::ExplorerBadgeCache::default(),
            badges_dirty: true,
            active_reconcile_paths: BTreeSet::new(),
            active_reconcile_jobs: Vec::new(),
            transforms,
            delete_local: false,
            delete_remote: false,
            key_gate: KeyGate::default(),
            empty_file_guard: cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new(),
        })
    }

    pub fn set_storage_config_path(&mut self, path: std::path::PathBuf) {
        self.reloader.set_storage_path(path);
    }

    pub fn load_transforms_from_storage(&mut self, storage: &Path, config: &Config) -> Result<()> {
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        self.set_storage_config_path(storage.to_path_buf());
        self.transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            Some(storage),
            &config.backend,
            &config.options,
            &config.credentials,
        )?;
        self.key_gate.reset();
        self.badges.clear();
        self.badges_dirty = true;
        Ok(())
    }

    /// Keep the configured encryption key even when stored files need another
    /// one. The next pass lists those files and records the key.
    pub fn accept_encryption_key(&mut self) {
        self.key_gate = KeyGate::Accept;
    }

    fn stored(&self) -> Stored<'_> {
        Stored { state: &self.state, drive: &self.drive, items: std::cell::OnceCell::new() }
    }

    fn check_encryption_key(&mut self) -> Result<()> {
        let mut gate = self.key_gate;
        gate.check(&self.state.workspace, "OneDrive", &self.stored(), self.transforms.as_ref())?;
        self.key_gate = gate;
        Ok(())
    }

    pub fn set_transforms(&mut self, transforms: Option<cloudsync_base::storage_transforms::WorkspaceTransforms>) {
        self.transforms = transforms;
        self.key_gate.reset();
        self.badges.clear();
        self.badges_dirty = true;
    }

    fn reload_transforms_if_changed(&mut self) -> Result<()> {
        let Some(prepared) = self.reloader.prepare_reload()? else {
            return Ok(());
        };
        let cfg = &prepared.config;
        let storage_path = self.reloader.storage_path().map(Path::to_path_buf);
        let next = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            storage_path.as_deref(),
            &cfg.backend,
            &cfg.options,
            &cfg.credentials,
        )?;
        content_key_check::admit(&self.state.workspace, "OneDrive", &self.stored(), next.as_ref(), false)?;
        self.transforms = next;
        self.badges.clear();
        self.badges_dirty = true;
        self.reloader.confirm_reload(prepared);
        eprintln!("OneDrive transparent preprocessor policy hot-reloaded.");
        Ok(())
    }

    fn load_due_reconcile_paths(&mut self, rules: &cloudsync_base::exclusions::Rules) {
        self.active_reconcile_paths.clear();
        self.active_reconcile_jobs.clear();
        let Ok(jobs) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::due_jobs(&self.state.workspace.state) else {
            return;
        };
        if jobs.is_empty() {
            return;
        }
        for (path, entry) in &self.state.baseline {
            if entry.folder || rules.excludes(path) {
                continue;
            }
            if !jobs.iter().any(|j| cloudsync_base::storage_transforms::job_matches_file(j, path)) {
                continue;
            }
            let desired = self
                .transforms
                .as_ref()
                .and_then(|t| t.codec_tag_for_path(path).ok())
                .unwrap_or("plain");
            if cloudsync_base::storage_transforms::codec_mismatch(entry.stored_codec.as_deref(), desired) {
                self.active_reconcile_paths.insert(path.clone());
            }
        }
        self.active_reconcile_jobs = jobs;
    }

    fn publish_preprocessor_badges(&mut self, rules: &cloudsync_base::exclusions::Rules, baseline: &Files) {
        if !self.badges_dirty {
            return;
        }
        #[cfg(windows)]
        if !cloudsync_base::cloud_native::owned_root(&self.state.workspace.root).unwrap_or(false) {
            return;
        }
        #[cfg(not(windows))]
        { let _ = (rules, baseline); self.badges_dirty = false; return; }
        #[cfg(windows)]
        {
            for (path, entry) in baseline {
                if let Ok(full) = self.state.workspace.path(path) {
                    if rules.excludes(path) {
                        self.badges.update(&full, 0);
                        continue;
                    }
                    let mask = if entry.folder {
                        self.transforms
                            .as_ref()
                            .and_then(|t| t.policy().resolve_directory(path).ok())
                            .map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false))
                            .unwrap_or(0)
                    } else {
                        cloudsync_base::storage_transforms::mask_from_codec_for_path(
                            path,
                            entry.stored_codec.as_deref(),
                            false,
                            false,
                            false,
                        )
                    };
                    self.badges.update(&full, mask);
                }
            }
            self.badges_dirty = false;
        }
    }
    pub fn set_deletions(&mut self, local: bool, remote: bool) {
        self.delete_local = local;
        self.delete_remote = remote;
    }

    fn has_local_change_for_scan(&self, scan: cloudsync_base::observer::Scan) -> bool {
        use cloudsync_base::observer::Scan;
        match scan {
            Scan::Unchanged => false,
            Scan::Full(_) => true,
            Scan::Paths(paths) => {
                let Ok(rules) = cloudsync_base::exclusions::Rules::read(&self.state.workspace.state) else {
                    return true;
                };
                for (path, _) in paths {
                    if rules.excludes(&path) {
                        continue;
                    }
                    let Ok(full) = self.state.workspace.path(&path) else { return true; };
                    match std::fs::symlink_metadata(&full) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if self.state.baseline.contains_key(&path) {
                                return true;
                            }
                        }
                        Err(_) => return true,
                        Ok(meta) => {
                            let Some(base) = self.state.baseline.get(&path) else { return true; };
                            if meta.is_dir() != base.folder {
                                return true;
                            }
                            if !meta.is_dir() {
                                if meta.len() != base.size {
                                    return true;
                                }
                                let Ok(inspected) = self.state.workspace.inspect(&path, None, true) else {
                                    return true;
                                };
                                if inspected.hash != base.hash || inspected.size != base.size {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
        }
    }

    #[doc(hidden)] #[inline]
    pub fn owner_history_advertisement(&self)->cloudsync_base::remote_history::HistoryTransportAdvertisement{self.drive.history_transport_advertisement()}
    #[doc(hidden)] #[inline]
    pub fn owner_recycle_advertisement(&self)->cloudsync_base::remote_recycle::RecycleAdvertisement{self.drive.recycle_advertisement()}
    /// Borrow the already-held workspace; this alone supplies no remote authority.
    #[doc(hidden)] #[inline]
    pub fn owner_workspace(&self)->&cloudsync_base::model::Workspace{&self.state.workspace}
    /// Owner application controls policy; this driver only supplies actual held scope.
    #[doc(hidden)]
    pub fn authenticated_owner_observation(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config)->Result<(&cloudsync_base::model::Workspace,String)>{
        verified.require_cloudsync()?;verified.verify_workspace_readonly(&self.state.workspace,config)?;
        self.drive.verify_family_destination(config)?;
        Ok((&self.state.workspace,self.state.authenticated_config_scope(&self.drive)?))
    }
    /// Read an exact prior native-deleted ID only on the actual admitted
    /// Personal drive. This is metadata, not a complete recycle view or grant.
    #[doc(hidden)]
    pub fn observe_native_deleted_member(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        object_id:&str,object_version:&str,parent_id:&str)->Result<cloudsync_base::remote_recycle::UnqualifiedNativeTrashMember>{
        self.authenticated_owner_observation(verified,config)?;
        let observed=self.drive.observe_native_deleted_member(object_id,object_version,parent_id)?;
        verified.verify_workspace_readonly(&self.state.workspace,config)?;
        Ok(observed)
    }
    pub fn run(&mut self, once: bool, interval: u64) -> Result<()> {
        self.run_with_owner_callback(once,interval,|_|Ok(()),|_,_|Ok(false))
    }
    /// Compile-time callback at settled sync-loop boundaries; a no-op is inlined.
    #[doc(hidden)]
    pub fn run_with_owner_callback<T,S,F>(&mut self, once:bool, interval:u64,start:S,mut owner:F)->Result<()> where S:FnOnce(&tokio::sync::mpsc::Sender<()>)->Result<T>,F:FnMut(&mut T,&Self)->Result<bool>{
        use std::time::{Duration, Instant};
        ensure!(
            (1..=86400).contains(&interval),
            "OneDrive interval must be 1..86400 seconds"
        );
        let (local_tx, mut local_rx) = cloudsync_base::observer::wake_channel();
        let mut owner_state=start(&local_tx)?;
        let observer = if once {
            None
        } else {
            match cloudsync_base::observer::Observer::start(&self.state.workspace.root, move || {
                let _ = local_tx.try_send(());
            }) {
                Ok(o) => Some(o),
                Err(error) => {
                    eprintln!("OneDrive local filesystem watcher unavailable ({error:#}); using interval polling");
                    None
                }
            }
        };
        let controls = ControlFiles::new(&self.state.workspace.state);
        let mut review = Review::default();
        let mut backoff = RetryBackoff::new(Duration::from_secs(300));
        let mut auto_repair = cloudsync_base::sync_autorepair::AutoRepair::new("onedrive", self.state.workspace.state.clone());
        let mut pending_audit = cloudsync_base::cloud_native::PendingAuditScheduler::new();
        let mut audit_startup_done = false;
        let mut paused = false;
        let mut last_error = false;
        loop {
            self.state.workspace.verify()?;
            if controls.take_stop()? {
                ensure!(!once, "OneDrive stopped before the requested pass");
                return Ok(());
            }
            if !once { let _=owner(&mut owner_state,self)?; }
            let active = controls.pause_active()?;
            ensure!(!once || !active, "OneDrive sync is paused");
            if paused != active {
                paused = active;
                sync_protocol::emit_sync_paused(paused);
            }
            if !paused {
                controls.take_sync(false)?;
                local_rx.clear();
                if let Some(obs) = &observer {
                    let _ = obs.take(false);
                }
                sync_protocol::emit_sync_start();
                if !once { review.begin(&self.state.workspace.root,&self.state.workspace.state,observer.as_ref()); }
                let mut outcome = self.sync_review(&mut review);
                let mut auto_retries = 0u32;
                while let Err(ref e) = outcome {
                    if once || auto_retries >= 3 || cloudsync_base::upload_source::is_deferred(e.as_ref()) {
                        break;
                    }
                    let delay = match auto_repair.plan(e) {
                        cloudsync_base::sync_autorepair::RepairDecision::RetryAfter { kind, delay } => {
                            match kind {
                                cloudsync_base::sync_autorepair::ErrorKind::AuthExpired => {
                                    self.drive.invalidate_cached_token();
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::StaleRemoteCursor
                                | cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                                | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                                | cloudsync_base::sync_autorepair::ErrorKind::TransientRemoteNotFound
                                | cloudsync_base::sync_autorepair::ErrorKind::MultipartOrUploadContention => {
                                    self.state.snapshot = None;
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::ConfigOrTransformDrift => {
                                    if let Some(path) = self.reloader.storage_path().map(Path::to_path_buf) {
                                        if let Ok(mut cfg) = Config::read(&path) {
                                            let _ = cloudsync_base::sync_autorepair::auto_repair_storage_config(&path, Some(&self.state.workspace.state), &mut cfg);
                                        }
                                    }
                                    let _ = self.reload_transforms_if_changed();
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::CloudProviderOrShellDrift => {
                                    self.badges.clear();
                                    self.badges_dirty = true;
                                }
                                _ => {}
                            }
                            delay
                        }
                        cloudsync_base::sync_autorepair::RepairDecision::BackoffWithPressure { .. } => break,
                        cloudsync_base::sync_autorepair::RepairDecision::Escalate { .. } => break,
                    };
                    auto_retries += 1;
                    if controls.stop_pending().unwrap_or(true) {
                        break;
                    }
                    cloudsync_transfer_io::sleep(delay);
                    local_rx.clear();
                    if let Some(obs) = &observer {
                        let _ = obs.take(false);
                    }
                    outcome = self.sync_review(&mut review);
                }
                match outcome {
                    Ok(()) => {
                        last_error = false;
                        backoff.record_ok();
                        auto_repair.record_ok();
                        sync_protocol::emit_sync_ok();
                        #[cfg(windows)]
                        if !audit_startup_done && cloudsync_base::cloud_native::owned_root(&self.state.workspace.root).unwrap_or(false) {
                            audit_startup_done = true;
                            if let Ok(rules) = cloudsync_base::exclusions::Rules::read(&self.state.workspace.state) {
                                let base = &self.state.baseline;
                                let _ = cloudsync_base::cloud_native::audit_pending_generic(
                                    "onedrive", &self.state.workspace.root, &rules, &mut pending_audit, true,
                                |rel| base.get(rel).filter(|e| !e.folder).map(|e| cloudsync_base::model::Entry { kind: "file".into(), size: e.size, modified: 0, hash: e.hash.clone(), file_key: e.local_id.clone(), ..cloudsync_base::model::Entry::default() }),
                                |rel| base.get(rel).map(|e| cloudsync_base::storage_transforms::mask_from_codec_for_path(rel, e.stored_codec.as_deref(), false, false, false)).unwrap_or(0),
                                |rel| self.transforms.as_ref().and_then(|t| t.policy().resolve_directory(rel).ok()).map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false)).unwrap_or(0),
                                cloudsync_base::cloud_native::settle_synced_directory_now,
                                );
                            }
                        }
                    }
                    Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref()) => {
                        if once { return Err(e); }
                        // The pass made all possible healthy progress. A local
                        // file still waiting for its owner is not a sync error.
                        last_error = false;
                        backoff.record_ok();
                        auto_repair.record_ok();
                        cloudsync_base::upload_source::emit_sync_deferred();
                    }
                    Err(e) if once || content_key_check::is_mismatch(&e) => return Err(e),
                    Err(e) => {
                        last_error = true;
                        backoff.record_err();
                        if cloudsync_base::sync_autorepair::is_offline_sync_error(&e) {
                            sync_protocol::emit_sync_status_error("offline", None, &format!("{e:#}"));
                        } else {
                            sync_protocol::emit_sync_error(&format!("{e:#}"));
                        }
                    }
                }
            }
            if once {
                return Ok(());
            }
            let mut wait_budget = if paused {
                Duration::from_secs(interval)
            } else {
                backoff.next_wait(Duration::from_secs(interval))
            };
            if !paused {
                if let Some(due) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::next_due_delay(&self.state.workspace.state) {
                    wait_budget = wait_budget.min(due.max(Duration::from_millis(250)));
                }
            }
            let start = Instant::now();
            while start.elapsed() < wait_budget
                && !controls.stop_pending()?
                && (paused || (!review.requested() && !controls.sync_pending()? && !cloudsync_base::storage_transforms::policy_reload_pending(&self.state.workspace.state)))
                && controls.pause_active()? == paused
            {
                #[cfg(windows)]
                if !paused && !last_error && pending_audit.should_run(Instant::now()) && cloudsync_base::cloud_native::owned_root(&self.state.workspace.root).unwrap_or(false) {
                    if let Ok(rules) = cloudsync_base::exclusions::Rules::read(&self.state.workspace.state) {
                        let base = &self.state.baseline;
                        if cloudsync_base::cloud_native::audit_pending_generic(
                            "onedrive", &self.state.workspace.root, &rules, &mut pending_audit, false,
                            |rel| base.get(rel).filter(|e| !e.folder).map(|e| cloudsync_base::model::Entry { kind: "file".into(), size: e.size, modified: 0, hash: e.hash.clone(), file_key: e.local_id.clone(), ..cloudsync_base::model::Entry::default() }),
                            |rel| base.get(rel).map(|e| cloudsync_base::storage_transforms::mask_from_codec_for_path(rel, e.stored_codec.as_deref(), false, false, false)).unwrap_or(0),
                            |rel| self.transforms.as_ref().and_then(|t| t.policy().resolve_directory(rel).ok()).map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false)).unwrap_or(0),
                            cloudsync_base::cloud_native::settle_synced_directory_now,
                        ).needs_resync { break; }
                    }
                }
                let signaled = local_rx.wait(Duration::from_millis(250));
                if signaled&&owner(&mut owner_state,self)?&&!paused { break; }
                if signaled && !paused && (!last_error || start.elapsed() >= Duration::from_secs(2))
                {
                    local_rx.clear();
                    local_rx.debounce(
                        cloudsync_base::observer::LOCAL_DEBOUNCE,
                        cloudsync_base::observer::LOCAL_DEBOUNCE_MAX,
                        || {
                            controls.stop_pending().unwrap_or(true)
                                || controls.sync_pending().unwrap_or(false)
                                || controls.pause_active().unwrap_or(true) != paused
                        },
                    );
                    let scan = observer
                        .as_ref()
                        .map(|obs| obs.take(false))
                        .unwrap_or(cloudsync_base::observer::Scan::Unchanged);
                    if self.has_local_change_for_scan(scan) {
                        break;
                    }
                }
            }
        }
    }

    pub fn sync_once(&mut self) -> Result<()> {
        self.sync_review(&mut Review::default())
    }

    #[cfg(test)]
    pub(super) fn sync_with_review(&mut self, review: &mut Review) -> Result<()> {
        self.sync_review(review)
    }

    #[cfg(test)]
    pub(super) fn workspace_paths(&self) -> (&Path, &Path) {
        (&self.state.workspace.root, &self.state.workspace.state)
    }

    fn sync_review(&mut self, review: &mut Review) -> Result<()> {
        self.state.workspace.verify()?;
        if let Err(e) = self.reload_transforms_if_changed() { eprintln!("OneDrive transform reload skipped: {e:#}"); }
        self.check_encryption_key()?;
        let rules = cloudsync_base::exclusions::Rules::read(&self.state.workspace.state)?;
        self.load_due_reconcile_paths(&rules);
        use cloudsync_base::transfer::{Capabilities,Method};
        Capabilities{files:true,upload:Method::OrderedSession,download:Method::VerifiedRanges}.publish();
        let _shell_results=rules.publish_shell_scope(&self.state.workspace.state,None);
        #[cfg(windows)]
        let native_scope=self.state.native_replacement_scope(&self.drive)?;
        #[cfg(windows)]
        let native_holds=super::native_replace::recover_before_scan(&mut self.state,&self.drive,&native_scope)?;
        let prior = self.state.snapshot.as_ref();
        let mut snapshot = self.drive.delta(prior)?;
        snapshot.map_file_names(prior)?;
        let mut remote = snapshot.paths(&self.drive.root_id)?;
        let mut old = prior
            .map(|s| s.paths(&self.drive.root_id))
            .transpose()?
            .unwrap_or_default();
        if let Some(prior) = prior {
            old.extend(prior.review_base.clone());
        }
        #[cfg(not(windows))]
        let (mut local, scan_deferred) = self.local.scan_included_deferred(&rules)?;
        #[cfg(windows)]
        let (mut local, mut scan_deferred)=self.local.scan_included_with_candidates(&rules,|path,physical|{
            use cloudsync_base::native_replacement::{inspect_existing_target_parent_candidate,NativeCandidateProvenance};
            match inspect_existing_target_parent_candidate(&self.state.workspace,&native_scope,physical)?{
                NativeCandidateProvenance::NotTransactionName=>Ok(None),
                NativeCandidateProvenance::OwnedActive=>Ok(Some(!self.state.baseline.contains_key(path)&&!remote.contains_key(path)&&!old.contains_key(path))),
                NativeCandidateProvenance::UnqualifiedRetain=>Ok(Some(false)),
            }
        })?;
        #[cfg(windows)]
        if !native_holds.paths.is_empty(){
            let held=||cloudsync_base::upload_source::UploadSourceError::Unknown("native replacement pending; retain".into());
            for path in &native_holds.paths{scan_deferred.insert(path.clone(),held());}
            for (path,entry) in &local{
                if native_holds.local_keys.contains(&entry.local_id){scan_deferred.insert(path.clone(),held());}
            }
            for (path,item) in remote.iter().chain(old.iter()){
                if native_holds.remote_ids.contains(&item.id){scan_deferred.insert(path.clone(),held());}
            }
        }
        let scan_incomplete = !scan_deferred.is_empty();
        let mut scan_holds = cloudsync_base::deferred_scan_paths::DeferredScanPaths::from_paths(scan_deferred.keys());
        let mut first_scan_deferred = scan_deferred.into_values().next().map(anyhow::Error::from);
        // A remote resync may discard every old baseline and a remote move
        // may relocate the very occupied item. Keep the previous cursor/tree
        // on such ambiguous structural passes instead of inventing absence.
        if scan_incomplete {
            let old_by_id: HashMap<_,_> = old.iter().map(|(p,o)|(o.id.as_str(),p.as_str())).collect();
            if snapshot.resync_upload || remote.iter().any(|(p,r)| old_by_id.get(r.id.as_str()).is_some_and(|before| *before != p.as_str())) {
                return Err(first_scan_deferred.take().expect("scan is incomplete"));
            }
        }
        // An unmounted volume can leave an empty directory at the same path.
        // Check the committed identities before a resync can clear the baseline.
        for (path, tracked) in self.state.baseline.iter().filter(|(_, e)| e.folder) {
            if let Some(entry) = local.get(path).filter(|e| e.folder) {
                ensure!(
                    entry.local_id == tracked.local_id,
                    "OneDrive tracked directory was replaced: {path}"
                );
            }
        }
        let mut baseline = self.state.baseline.clone();
        if scan_incomplete {
            // Without a complete local census, don't convert a local rename
            // into a fresh upload + old-name deletion. Hold both known ends.
            let prior_by_key: HashMap<_,_> = baseline.iter().filter(|(_,e)| !e.local_id.is_empty())
                .map(|(p,e)|(e.local_id.as_str(),p.as_str())).collect();
            for (path, entry) in &local {
                if let Some(&prior_path) = prior_by_key.get(entry.local_id.as_str()) {
                    if prior_path != path.as_str() {
                        scan_holds.insert(path);
                        scan_holds.insert(prior_path);
                    }
                }
            }
            // Missing-side propagation is not authorized by an incomplete
            // scan. Keep existing rows regardless of which side is missing.
            for path in baseline.keys() {
                if !local.contains_key(path) || !remote.contains_key(path) { scan_holds.insert(path); }
            }
            // A healthy sibling may depend on creating a not-yet-synced
            // ancestor of an occupied leaf. Hold that entire new subtree
            // rather than failing the pass later on the missing parent ID.
            for (path, entry) in &local {
                if entry.folder && !remote.contains_key(path) && scan_holds.related(path) { scan_holds.insert(path); }
            }
            for (path, item) in &remote {
                if item.folder && !local.contains_key(path) && scan_holds.related(path) { scan_holds.insert(path); }
            }
        }
        let held_by_scan = |path: &str| scan_holds.related(path);
        if !scan_incomplete {
            self.empty_file_guard.prune_absent(|rel| local.contains_key(rel));
        }
        if snapshot.resync_upload {
            // Graph requests that all divergent local copies be preserved,
            // even those equal to the previously committed baseline.
            if review.active() {
                baseline.retain(|p,_|!local.contains_key(p) && remote.contains_key(p));
            } else {
                old.clear();
                baseline.clear();
            }
        }
        baseline.retain(|path, _| !rules.excludes(path));
        old.retain(|path, _| baseline.contains_key(path));
        let mut ignored = Vec::new();
        remote.retain(|path, item| {
            if rules.excludes(path) {
                ignored.push((path.clone(), item.clone()));
                false
            } else {
                true
            }
        });
        let ignored_ids: HashSet<_> = ignored.iter().map(|(_, item)| item.id.as_str()).collect();
        ensure!(!old.values().any(|item|ignored_ids.contains(item.id.as_str())),
            "OneDrive item moved into an excluded path. Review both paths and adjust exclusions before resuming");
        check_paths_pre_moves(&local, &remote, &baseline, &old, snapshot.resync_upload)?;

        // First create the destination of any remote moves. Children of
        // renamed folders need no individual change records from Graph.
        let by_id: HashMap<_, _> = remote
            .iter()
            .map(|(p, r)| (r.id.as_str(), p.as_str()))
            .collect();
        let local_lower: HashSet<String> = local.keys().map(|p| p.to_lowercase()).collect();
        let mut moves = Vec::new();
        let mut moved_dirs = HashSet::new();
        for (from, item) in &old {
            let Some(&to) = by_id.get(item.id.as_str()) else {
                continue;
            };
            if held_by_scan(from) || held_by_scan(to) { continue; }
            let to_lower = to.to_lowercase();
            let same_case_slot = from.to_lowercase() == to_lower;
            if from == to
                || remote.contains_key(from)
                || baseline.contains_key(to)
                || local.contains_key(to)
                || (!same_case_slot && local_lower.contains(&to_lower))
            {
                continue;
            }
            if item.folder {
                moved_dirs.insert(from.clone());
            } else if local.contains_key(from) {
                moves.push((from.clone(), to.to_owned()));
            }
        }
        let mut required = HashSet::new();
        for (_, to) in &moves {
            let mut p = split(to).0;
            while !p.is_empty() {
                required.insert(p.to_owned());
                p = split(p).0;
            }
        }
        for (path, item) in &remote {
            if item.folder && !local.contains_key(path) && required.contains(path) {
                local.insert(path.clone(), self.local.mkdir(path)?);
                sync_protocol::emit_activity(path, "create", ItemKind::Dir, 0, now_unix_secs());
            }
        }
        for (from, to) in moves {
            let entry = local
                .remove(&from)
                .context("missing OneDrive rename source")?;
            let kind = if entry.folder {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            self.local.rename(&from, &to, &entry)?;
            local.insert(to.clone(), entry);
            sync_protocol::emit_activity(&to, "move", kind, size, now_unix_secs());
            if let Some(prior) = baseline.remove(&from) {
                baseline.insert(to.clone(), prior);
            }
            if let Some(prior) = old.remove(&from) {
                old.insert(to, prior);
            }
        }
        drop(by_id);

        // Keep the remote identity (and version history) when the same
        // filesystem object has moved. Equal bytes alone are insufficient.
        if !snapshot.resync_upload && !scan_incomplete {
            let mut protected = HashSet::new();
            for (path, _) in &ignored {
                let mut parent = split(path).0;
                while !parent.is_empty() && protected.insert(parent.to_owned()) {
                    parent = split(parent).0;
                }
            }
            self.local_moves(
                &local,
                &mut remote,
                &mut old,
                &mut baseline,
                &protected,
                &rules,
            )?;
        }
        check_paths(&local, &remote, &baseline)?;

        let paths: BTreeSet<_> = local
            .keys()
            .chain(remote.keys())
            .chain(baseline.keys())
            .cloned()
            .collect();
        let policy = ThreeWayDeletePolicy {
            delete_remote: self.delete_remote,
            delete_local: self.delete_local,
            delete_empty_dirs: true,
        };
        let mut decisions = BTreeMap::new();
        if review.active() {
            for path in &paths {
                if held_by_scan(path) { continue; }
                if local.contains_key(path) { continue; }
                if let Some(choice) = review.ancestor(path) {
                    decisions.insert(path.clone(),choice);
                    continue;
                }
                let (Some(item),Some(prior)) = (remote.get(path),baseline.get(path)) else {continue};
                let prefix = format!("{path}/");
                let children = if item.folder {
                    remote.range(prefix.clone()..).take_while(|(p,_)|p.starts_with(&prefix)).count()
                } else {0};
                let blocked = if snapshot.resync_upload || !old.get(path).is_some_and(|last|
                    last.id==item.id && last.etag==item.etag && last.parent_id==item.parent_id) { "changed" }
                    else if children > 0 { "nonempty" }
                    else if item.folder && ignored.iter().any(|(p,_)|p.starts_with(&prefix)) { "outside-scope" }
                    else { "" };
                let choice = review.missing(path,&(item,prior,old.get(path)),!item.folder,children,blocked,self.delete_remote)?;
                decisions.insert(path.clone(),choice);
            }
        }
        let mut retire = HashSet::new();
        let mut recycle = HashSet::new();
        let mut drop_baseline = HashSet::new();
        let mut retain_local_missing = HashSet::new();
        let mut retain_remote_missing = HashSet::new();
        let mut need_local = HashSet::new();
        let mut need_remote = HashSet::new();
        // A directory may disappear only if every descendant also disappears.
        // A concurrent addition or edit keeps its ancestors alive.
        for path in paths.iter().rev() {
            if held_by_scan(path) {
                required.insert(split(path).0.to_owned());
                continue;
            }
            let l = local.get(path);
            let r = remote.get(path);
            let prev = baseline.get(path);
            let cloud = old.get(path);
            let folder = l.is_some_and(|e| e.folder)
                || r.is_some_and(|e| e.folder)
                || prev.is_some_and(|e| e.folder);
            if l.is_none() && r.is_none() {
                if let Some(MissingSideAction::ClearBothMissingBaseline) = classify_missing_side(
                    prev.is_some(),
                    false,
                    false,
                    folder,
                    true,
                    policy,
                ) {
                    continue;
                }
            }
            if let Some(choice) = decisions.get(path) {
                match choice {
                    MissingChoice::Hold => {
                        retain_local_missing.insert(path.clone());
                        required.insert(split(path).0.to_owned());
                    }
                    MissingChoice::Remove => { recycle.insert(path.clone()); }
                    MissingChoice::Restore => {
                        required.insert(split(path).0.to_owned());
                        need_local.insert(split(path).0.to_owned());
                    }
                }
                continue;
            }
            if !snapshot.resync_upload {
                if l.is_some() && l == prev && r.is_none() {
                    if !required.contains(path) && moved_dirs.contains(path) {
                        retire.insert(path.clone());
                        continue;
                    }
                    match classify_missing_side(
                        true,
                        true,
                        false,
                        folder,
                        !required.contains(path),
                        policy,
                    ) {
                        Some(MissingSideAction::PropagateDelete) => {
                            retire.insert(path.clone());
                            continue;
                        }
                        Some(MissingSideAction::RetainBaselineNoResurrect)
                            if !folder || !need_remote.contains(path) =>
                        {
                            if folder && required.contains(path) && review.active() {
                                let full = self.state.workspace.path(path)?;
                                let (children, has_special) = cloudsync_base::sync_decision::count_local_dir_children(&full);
                                let blocked = if has_special { "reparse-or-symlink" } else { "" };
                                let info = cloudsync_base::sync_decision::LocalRetainedInfo::capture(
                                    &(path, l, prev),
                                    children,
                                    false,
                                    blocked,
                                )?;
                                match review.local_retained(path, info)? {
                                    cloudsync_base::sync_decision::LocalRetainedChoice::KeepAndUpload => {
                                        #[cfg(windows)]
                                        cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                        let prefix = format!("{path}/");
                                        retire.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                        retain_remote_missing.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                        required.insert(split(path).0.to_owned());
                                        need_remote.insert(split(path).0.to_owned());
                                        continue;
                                    }
                                    cloudsync_base::sync_decision::LocalRetainedChoice::ExcludeLocal => {
                                        cloudsync_base::sync_decision::exclude_local_dir(&self.state.workspace.state, path)?;
                                        #[cfg(windows)]
                                        cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                        let prefix = format!("{path}/");
                                        retire.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                        retain_remote_missing.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                        drop_baseline.insert(path.clone());
                                        for p in &paths {
                                            if p.starts_with(&prefix) {
                                                drop_baseline.insert(p.clone());
                                            }
                                        }
                                        continue;
                                    }
                                    cloudsync_base::sync_decision::LocalRetainedChoice::RecycleLocal => {
                                        let key = l.map(|e| e.local_id.as_str()).unwrap_or("");
                                        if cloudsync_base::sync_decision::move_dir_to_recycle_bin(&self.state.workspace.root, path, key).is_ok() {
                                            #[cfg(windows)]
                                            cloudsync_base::platform::publish_file_feedback(&full, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                            let prefix = format!("{path}/");
                                            retire.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                            retain_remote_missing.retain(|p: &String| p != path && !p.starts_with(&prefix));
                                            drop_baseline.insert(path.clone());
                                            for p in &paths {
                                                if p.starts_with(&prefix) {
                                                    drop_baseline.insert(p.clone());
                                                }
                                            }
                                            continue;
                                        }
                                    }
                                    cloudsync_base::sync_decision::LocalRetainedChoice::Hold => {}
                                }
                            }
                            retain_remote_missing.insert(path.clone());
                            required.insert(split(path).0.to_owned());
                            continue;
                        }
                        _ => {}
                    }
                }
                if l.is_none()
                    && r.is_some()
                    && prev.is_some()
                    && cloud
                        .zip(r)
                        .is_some_and(|(a, b)| a.id == b.id && (folder || a.etag == b.etag))
                {
                    match classify_missing_side(
                        true,
                        false,
                        true,
                        folder,
                        !required.contains(path),
                        policy,
                    ) {
                        Some(MissingSideAction::PropagateDelete) => {
                            recycle.insert(path.clone());
                            continue;
                        }
                        Some(MissingSideAction::RetainBaselineNoResurrect)
                            if !folder || !need_local.contains(path) =>
                        {
                            retain_local_missing.insert(path.clone());
                            required.insert(split(path).0.to_owned());
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            required.insert(split(path).0.to_owned());
            if l.is_some() {
                need_remote.insert(split(path).0.to_owned());
            }
            if r.is_some() {
                need_local.insert(split(path).0.to_owned());
            }
        }
        let mut next = Files::new();
        let mut persisted_retained_remote_missing = BTreeSet::new();
        let mut workers=cloudsync_base::transfer::FileBatches::default();
        let mut remaining=paths.iter().peekable();
        let file_limit=cloudsync_base::transfer::limits().files;
        let mut pass_mutated = false;
        let mut first_isolated_err: Option<anyhow::Error> = None;
        let mut first_deferred: Option<anyhow::Error> = first_scan_deferred;
        #[cfg(windows)]
        let mut native_pending=Vec::new();
        let mut isolated_count = 0usize;
        const MAX_ISOLATED: usize = 64;
        while let Some(path)=remaining.next(){
            if held_by_scan(path) {
                if let Some(prev) = baseline.get(path) {
                    next.insert(path.clone(), prev.clone());
                    if remote.get(path).is_none() {
                        persisted_retained_remote_missing.insert(path.clone());
                    } else if let Some(prior_item) = old.get(path) {
                        snapshot.review_base.insert(path.clone(), prior_item.clone());
                    }
                }
                continue;
            }
            // Reconciliation and directory effects are barriers. Only plain
            // uploads/downloads can run together, each on a distinct leaf.
            let direction=|p:&str|->Option<bool>{
                if held_by_scan(p) { return None; }
                #[cfg(windows)]
                if local.contains_key(p)&&remote.contains_key(p)&&
                    baseline.get(p)==local.get(p)&&!old.get(p).zip(remote.get(p)).is_some_and(|(a,b)|same_content(a,b)){
                    return None; // owner-qualified native replacement is a serial barrier
                }
                if retire.contains(p)||recycle.contains(p)||drop_baseline.contains(p)||retain_local_missing.contains(p)
                    ||retain_remote_missing.contains(p)||decisions.contains_key(p){return None;}
                let left=local.get(p);
                let right=remote.get(p);
                let prior=baseline.get(p);
                if left.is_some_and(|e|e.folder)||right.is_some_and(|e|e.folder){return None;}
                match (left,right) {
                    (Some(_),None)=>Some(true),
                    (None,Some(_))=>Some(false),
                    (Some(entry),Some(item))=>{
                        let unchanged=old.get(p).is_some_and(|base|same_content(base,item));
                        match (Some(entry)==prior,unchanged){
                            (true,false)=>Some(false),
                            (false,true)=>Some(true),
                            _=>None,
                        }
                    }
                    _=>None,
                }
            };
            if let Some(upload)=direction(path).filter(|_|file_limit>1){
                let mut batch=vec![(path,upload)];
                while batch.len()<file_limit{
                    let Some(&candidate)=remaining.peek() else{break};
                    let Some(send)=direction(candidate) else{break};
                    batch.push((candidate,send));
                    remaining.next();
                }
                let mut active_batch = Vec::with_capacity(batch.len());
                for (p, send) in batch {
                    if send {
                        let entry = &local[p];
                        let wire_size = if self.transforms.as_ref().is_some_and(|tx| tx.active_for_path(p).unwrap_or(true)) {
                            1
                        } else {
                            entry.size
                        };
                        if let Ok(fp) = self.state.workspace.path(p) {
                            if self.empty_file_guard.should_skip_zero_byte_upload(
                                p,
                                &fp,
                                &entry.local_id,
                                wire_size,
                                cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                            ) {
                                if let Some(prev) = baseline.get(p) {
                                    next.insert(p.to_owned(), prev.clone());
                                    if let (Some(_), Some(prior_item)) = (remote.get(p), old.get(p)) {
                                        snapshot.review_base.insert(p.to_owned(), prior_item.clone());
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    active_batch.push((p, send));
                }
                let disk=&self.local;
                let drive=&self.drive;
                let work=&self.state.workspace.work;
                let transforms=self.transforms.as_ref();
                let results=workers.run(active_batch,|(p,send)| -> Result<(&str, bool, Result<(Entry, Option<Item>)>)> {
                    let outcome = if send{
                        let mut entry=local[p].clone();
                        match upload_file(disk,drive,&remote,work,transforms,p,&entry) {
                            Ok((item,codec,wire_size)) => {
                                entry.stored_codec=codec;
                                entry.stored_size=wire_size;
                                Ok((entry,Some(item)))
                            }
                            Err(e) => Err(e),
                        }
                    }else{
                        let item=&remote[p];
                        let recorded_codec=baseline.get(p).and_then(|b|b.stored_codec.as_deref());
                        receive_file(disk,drive,transforms,recorded_codec,p,local.get(p),item)
                            .map(|entry| (entry, None))
                    };
                    Ok((p, send, outcome))
                })?;
                for result in results{
                    let (p, was_upload, outcome) = result?;
                    match outcome {
                        Ok((entry,uploaded)) => {
                            let action=if let Some(item)=uploaded{
                                if let Ok(fp) = self.state.workspace.path(p) {
                                    self.empty_file_guard.clear_on_success(p, &fp);
                                }
                                remote.insert(p.to_owned(),item);
                                "upload"
                            }else{"download"};
                            pass_mutated = true;
                            sync_protocol::emit_activity(p,action,ItemKind::File,entry.size,now_unix_secs());
                            next.insert(p.to_owned(),entry);
                        }
                        Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref()) => {
                            if first_deferred.is_none() { first_deferred = Some(e); }
                            if let Some(prev) = baseline.get(p) {
                                next.insert(p.to_owned(), prev.clone());
                                if remote.get(p).is_none() {
                                    persisted_retained_remote_missing.insert(p.to_owned());
                                } else if let Some(prior_item) = old.get(p) {
                                    // Same size is not same remote revision.
                                    // Keep the actual comparison base for retry.
                                    snapshot.review_base.insert(p.to_owned(), prior_item.clone());
                                }
                            }
                        }
                        Err(e) if was_upload && {
                            let entry = &local[p];
                            let wire_size = if self.transforms.as_ref().is_some_and(|tx| tx.active_for_path(p).unwrap_or(true)) {
                                1
                            } else {
                                entry.size
                            };
                            self.state.workspace.path(p).ok().is_some_and(|fp| {
                                self.empty_file_guard.handle_upload_error(p, &fp, &entry.local_id, wire_size, &e)
                            })
                        } => {
                            if let Some(prev) = baseline.get(p) {
                                next.insert(p.to_owned(), prev.clone());
                                if let (Some(_), Some(prior_item)) = (remote.get(p), old.get(p)) {
                                    snapshot.review_base.insert(p.to_owned(), prior_item.clone());
                                }
                            }
                        }
                        Err(e) if isolated_count < MAX_ISOLATED && cloudsync_base::sync_autorepair::is_isolatable_local_file_error(&e) => {
                            isolated_count += 1;
                            if first_isolated_err.is_none() {
                                first_isolated_err = Some(e);
                            }
                            // The next pass compares with the same baseline and the same
                            // remote revision as this one, whatever their sizes are.
                            if let Some(prev) = baseline.get(p) {
                                next.insert(p.to_owned(), prev.clone());
                                if let (Some(_), Some(prior_item)) = (remote.get(p), old.get(p)) {
                                    snapshot.review_base.insert(p.to_owned(), prior_item.clone());
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
                continue;
            }
            if retire.contains(path) || recycle.contains(path) || drop_baseline.contains(path) {
                continue;
            }
            let l = local.get(path);
            let r = remote.get(path);
            if l.is_none() && r.is_none() {
                // Both sides deleted: baseline row cleared.
                continue;
            }
            if retain_local_missing.contains(path) {
                if let Some(prior) = old.get(path).filter(|_| r.is_some()) {
                    snapshot.review_base.insert(path.clone(),prior.clone());
                }
                if let Some(prev) = baseline.get(path) {
                    next.insert(path.clone(), prev.clone());
                }
                continue;
            }
            if retain_remote_missing.contains(path) {
                if let Some(prev) = baseline.get(path) {
                    next.insert(path.clone(), prev.clone());
                    persisted_retained_remote_missing.insert(path.clone());
                }
                continue;
            }
            if l.is_some_and(|v| v.folder) || r.is_some_and(|v| v.folder) {
                let directory = match l {
                    Some(d) => d.clone(),
                    None => {
                        let d = self.local.mkdir(path)?;
                        pass_mutated = true;
                        sync_protocol::emit_activity(
                            path,
                            "create",
                            ItemKind::Dir,
                            0,
                            now_unix_secs(),
                        );
                        d
                    }
                };
                if r.is_none() {
                    let folder = self.drive.mkdir(path)?;
                    ensure!(
                        folder.parent_id == parent_id(&self.drive, &remote, path)?,
                        "OneDrive folder parent changed"
                    );
                    remote.insert(path.clone(), folder);
                    pass_mutated = true;
                    sync_protocol::emit_activity(
                        path,
                        "create",
                        ItemKind::Dir,
                        0,
                        now_unix_secs(),
                    );
                }
                next.insert(path.clone(), directory);
                continue;
            }

            let previous = baseline.get(path);
            let unchanged = r
                .zip(old.get(path))
                .is_some_and(|(new, old)| same_content(old, new));
            let mut choice = None;
            if let (Some(entry), Some(item)) = (l, r) {
                if review.active() && !unchanged && previous != Some(entry) {
                    let fp = self.state.workspace.path(path)?;
                    let stamp = std::fs::symlink_metadata(&fp)?.modified()?.duration_since(UNIX_EPOCH).ok();
                    let data = ReviewItem::capture(&(entry,item,previous,old.get(path),stamp),
                        stamp.map_or(0,|d|d.as_secs()),item.modified,entry.size,item.size)?;
                    let recorded_codec = previous.and_then(|b| b.stored_codec.as_deref());
                    if !non_plain_codec(recorded_codec) && !self.transforms.as_ref().is_some_and(|tx| tx.active_for_path(path).unwrap_or(true)) && item.size == entry.size && !review.already_compared(path,&data) {
                        let mut hash = blake3::Hasher::new();
                        self.drive.download(item,0,item.size,&mut hash)?;
                        self.local.verify_file(path,entry)?;
                        if hash.finalize().to_hex().as_str()==entry.hash {
                            next.insert(path.clone(),entry.clone());
                            cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::ResolvedWarning);
                            continue;
                        }
                    }
                    choice = review.file(path,data)?;
                    if choice.is_none() {
                        if let (Some(prior),Some(last)) = (previous,old.get(path)) {
                            next.insert(path.clone(),prior.clone());
                            snapshot.review_base.insert(path.clone(),last.clone());
                        }
                        cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::Conflict);
                        cloudsync_base::platform::refresh_file(&fp);
                        continue;
                    }
                    let live = self.drive.get(&item.id)?.context("OneDrive conflict target missing")?;
                    ensure!(live.id==item.id && live.etag==item.etag && live.parent_id==item.parent_id
                        && live.name==item.name && !live.folder, "OneDrive conflict changed");
                    self.local.verify_file(path,entry)?;
                }
            }
            let entry = match (l, r) {
                (Some(entry), Some(_)) if unchanged && Some(entry) == previous && !self.active_reconcile_paths.contains(path) => {
                    previous.cloned().unwrap_or_else(|| entry.clone())
                }
                (Some(entry), _) if r.is_none() || unchanged || choice==Some(Choice::Local) => {
                    let wire_size = if self.transforms.as_ref().is_some_and(|tx| tx.active_for_path(path).unwrap_or(true)) {
                        1
                    } else {
                        entry.size
                    };
                    let fp = self.state.workspace.path(path)?;
                    if self.empty_file_guard.should_skip_zero_byte_upload(
                        path,
                        &fp,
                        &entry.local_id,
                        wire_size,
                        cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                    ) {
                        if let Some(prev) = previous {
                            next.insert(path.clone(), prev.clone());
                            if let (Some(_), Some(prior_item)) = (remote.get(path), old.get(path)) {
                                snapshot.review_base.insert(path.clone(), prior_item.clone());
                            }
                        }
                        continue;
                    }
                    let result = upload_file(
                        &self.local,
                        &self.drive,
                        &remote,
                        &self.state.workspace.work,
                        self.transforms.as_ref(),
                        path,
                        entry,
                    );
                    let (item, codec, wire_size) = match result {
                        Ok(value) => {
                            self.empty_file_guard.clear_on_success(path, &fp);
                            value
                        }
                        Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref()) => {
                            if first_deferred.is_none() { first_deferred = Some(e); }
                            if let Some(prev) = previous {
                                next.insert(path.clone(), prev.clone());
                                if remote.get(path).is_none() {
                                    persisted_retained_remote_missing.insert(path.clone());
                                } else if let Some(prior_item) = old.get(path) {
                                    snapshot.review_base.insert(path.clone(), prior_item.clone());
                                }
                            }
                            continue;
                        }
                        Err(e) if self.empty_file_guard.handle_upload_error(path, &fp, &entry.local_id, wire_size, &e) => {
                            if let Some(prev) = previous {
                                next.insert(path.clone(), prev.clone());
                                if let (Some(_), Some(prior_item)) = (remote.get(path), old.get(path)) {
                                    snapshot.review_base.insert(path.clone(), prior_item.clone());
                                }
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    remote.insert(path.clone(), item);
                    pass_mutated = true;
                    sync_protocol::emit_activity(
                        path,
                        "upload",
                        ItemKind::File,
                        entry.size,
                        now_unix_secs(),
                    );
                    let mut stamped = entry.clone();
                    stamped.stored_codec = codec;
                    stamped.stored_size = wire_size;
                    stamped
                }
                (Some(entry), Some(item)) if Some(entry) != previous && choice!=Some(Choice::Remote) => {
                    let recorded_codec = previous.and_then(|b| b.stored_codec.as_deref());
                    let merged = self.merge(path, entry, item, recorded_codec)?;
                    pass_mutated = true;
                    sync_protocol::emit_activity(
                        path,
                        "download",
                        ItemKind::File,
                        merged.size,
                        now_unix_secs(),
                    );
                    merged
                }
                (_, Some(item)) => {
                    let recorded_codec = previous.and_then(|b| b.stored_codec.as_deref());
                    #[cfg(windows)]
                    let received=if let Some(entry)=l{
                        // No native destructive replacement unless this is
                        // the exact paired prior leaf and local generation
                        // (or an explicit user KeepRemote conflict resolution
                        // whose current local entry was just verified above).
                        let explicit_keep_remote = choice == Some(Choice::Remote);
                        let qualified=previous.zip(old.get(path)).filter(|(base,prior)|
                            (*base==entry || explicit_keep_remote)&&!prior.folder&&
                            prior.parent_id==item.parent_id&&prior.name==item.name&&
                            self.state.baseline.get(path).is_some_and(|persisted|super::native_replace::exact_entry(persisted,base)));
                        let Some((prior_baseline,prior))=qualified else{
                            if first_deferred.is_none(){first_deferred=Some(anyhow::anyhow!("native replacement paired owner unavailable; retain {path}"));}
                            if let Some(prev)=previous{next.insert(path.clone(),prev.clone());}
                            if let Some(prior)=old.get(path){snapshot.review_base.insert(path.clone(),prior.clone());}
                            continue;
                        };
                        let mut progress=cloudsync_base::transfer::FileProgress::start(
                            self.local.root_path(),path,false,item.size,Some(entry.local_id.as_str()));
                        let (entry,pending)=match super::native_replace::receive_existing(&self.state,&self.local,&self.drive,
                            path,prior_baseline,entry,item,prior,self.transforms.as_ref(),recorded_codec,&mut progress){
                            Ok(value)=>value,
                            Err(error) if super::native_replace::known_unpublished_admission(&error)=>{
                                // No reservation, candidate, or publication
                                // occurred. Keep exact paired prior while
                                // healthy unrelated siblings can continue.
                                if first_deferred.is_none(){first_deferred=Some(error);}
                                next.insert(path.clone(),prior_baseline.clone());
                                snapshot.review_base.insert(path.clone(),prior.clone());
                                continue;
                            }
                            Err(error)=>return Err(error), // may own a pending phase; do not guess
                        };
                        if let Some(pending)=pending{native_pending.push(pending);}
                        progress.complete();entry
                    }else{
                        receive_file(&self.local,&self.drive,self.transforms.as_ref(),recorded_codec,path,l,item)?
                    };
                    #[cfg(not(windows))]
                    let received = receive_file(
                        &self.local,
                        &self.drive,
                        self.transforms.as_ref(),
                        recorded_codec,
                        path,
                        l,
                        item,
                    )?;
                    pass_mutated = true;
                    sync_protocol::emit_activity(
                        path,
                        "download",
                        ItemKind::File,
                        received.size,
                        now_unix_secs(),
                    );
                    received
                }
                (_, None) => unreachable!("local-only paths are uploaded above"),
            };
            if choice.is_some() {
                let fp = self.state.workspace.path(path)?;
                cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::ResolvedWarning);
                cloudsync_base::platform::refresh_file(&fp);
            }
            next.insert(path.clone(), entry);
        }

        for path in paths.iter().rev() {
            if retire.contains(path) {
                let entry = &local[path];
                self.local.retire(path, entry)?;
                sync_protocol::emit_activity(
                    path,
                    "delete",
                    if entry.folder {
                        ItemKind::Dir
                    } else {
                        ItemKind::File
                    },
                    entry.size,
                    now_unix_secs(),
                );
            } else if recycle.contains(path) {
                let item = &remote[path];
                let kind = if item.folder {
                    ItemKind::Dir
                } else {
                    ItemKind::File
                };
                let size = item.size;
                if decisions.get(path)==Some(&MissingChoice::Remove) {
                    self.state.workspace.verify()?;
                    ensure!(!self.state.workspace.inspect(path,None,true)?.exists(),"OneDrive local path reappeared");
                    // Keep the exact reviewed eTag. Never replace it with a
                    // newly fetched version in the interactive branch.
                    self.drive.delete(item)?;
                } else if item.folder {
                    // Removing children can change their parent's eTag.
                    let fresh = self
                        .drive
                        .get(&item.id)?
                        .context("OneDrive folder disappeared")?;
                    ensure!(
                        fresh.folder
                            && fresh.parent_id == item.parent_id
                            && fresh.name == item.name,
                        "OneDrive folder changed during sync"
                    );
                    self.drive.delete(&fresh)?;
                } else {
                    self.drive.delete(item)?;
                }
                remote.remove(path);
                sync_protocol::emit_activity(path, "delete", kind, size, now_unix_secs());
            }
        }
        // Fold our confirmed writes into the snapshot without advancing past
        // concurrent changes. The next delta also includes our own writes.
        snapshot.logical_names = remote.iter().chain(ignored.iter().map(|(p,i)|(p,i)))
            .filter_map(|(path,item)| {
                let leaf=split(path).1;
                (!item.folder && leaf!=item.name).then(||(item.id.clone(),leaf.to_owned()))
            }).collect();
        snapshot.items = remote
            .into_values()
            .chain(ignored.into_iter().map(|(_, item)| item))
            .map(|item| (item.id.clone(), item))
            .collect();
        snapshot.resync_upload = false;
        snapshot.retained_remote_missing = persisted_retained_remote_missing;
        let (summary_files, summary_bytes) = next
            .values()
            .filter(|e| !e.folder)
            .fold((0u64, 0u64), |(f, b), e| (f + 1, b.saturating_add(e.size)));
        if let Some(err) = first_isolated_err {
            if pass_mutated {
                self.badges_dirty = true;
            }
            #[cfg(windows)]
            super::native_replace::commit_downloads(&mut self.state,&self.drive,snapshot, next,&native_pending)?;
            #[cfg(not(windows))]
            self.state.commit(snapshot, next)?;
            return Err(err);
        }
        if let Some(deferred) = first_deferred {
            if pass_mutated { self.badges_dirty = true; }
            // Healthy baseline updates are durable, deferred entries keep
            // their old identity and transform jobs are not completed.
            #[cfg(windows)]
            super::native_replace::commit_downloads(&mut self.state,&self.drive,snapshot, next,&native_pending)?;
            #[cfg(not(windows))]
            self.state.commit(snapshot, next)?;
            return Err(deferred);
        }
        if pass_mutated || !self.active_reconcile_jobs.is_empty() {
            self.badges_dirty = true;
        }
        #[cfg(windows)]
            super::native_replace::commit_downloads(&mut self.state,&self.drive,snapshot, next.clone(),&native_pending)?;
            #[cfg(not(windows))]
            self.state.commit(snapshot, next.clone())?;
        self.publish_preprocessor_badges(&rules, &next);
        if !self.active_reconcile_jobs.is_empty() {
            let done = std::mem::take(&mut self.active_reconcile_jobs);
            self.active_reconcile_paths.clear();
            let _ = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::complete_jobs(&self.state.workspace.state, &done);
        }
        review.summary(summary_files,summary_bytes,None);
        Ok(())
    }

    fn local_moves(
        &self,
        local: &Files,
        remote: &mut Remote,
        old: &mut Remote,
        baseline: &mut Files,
        protected: &HashSet<String>,
        rules: &cloudsync_base::exclusions::Rules,
    ) -> Result<()> {
        let mut added = HashMap::new();
        for (path, l) in local {
            if !baseline.contains_key(path) && !remote.contains_key(path) {
                ensure!(
                    added.insert(&l.local_id, path).is_none(),
                    "duplicate OneDrive local identity"
                );
            }
        }
        let mut moves = Vec::new();
        for (from, b) in baseline.iter() {
            let Some(&to) = added.get(&b.local_id) else {
                continue;
            };
            if !local.contains_key(from)
                && !protected.contains(from)
                && local[to] == *b
                && remote
                    .get(from)
                    .zip(old.get(from))
                    .is_some_and(|(r, o)| r.id == o.id && (r.folder || r.etag == o.etag))
            {
                moves.push((from.clone(), to.clone()));
            }
        }
        for (from, to) in moves {
            let (parent, name) = split(&to);
            // Moving a directory already carried its unchanged descendants.
            if !remote.contains_key(&from)
                || remote.contains_key(&to)
                || (!parent.is_empty() && !remote.contains_key(parent))
            {
                continue;
            }
            if local[&to].folder {
                let prefix = format!("{from}/");
                for (path, _) in remote
                    .range(prefix.clone()..)
                    .take_while(|(p, _)| p.starts_with(&prefix))
                {
                    ensure!(
                        !rules.excludes(&format!("{to}{}", &path[from.len()..])),
                        "OneDrive directory move crosses an exclusion. Review exclusions for {to}"
                    );
                }
                ensure!(
                    self.local.directory(&to)? == local[&to],
                    "local directory changed before move"
                );
            } else {
                self.local.verify_file(&to, &local[&to])?;
            }
            let wire=if remote[&from].folder {std::borrow::Cow::Borrowed(name)}
                else if split(&from).1==name {std::borrow::Cow::Borrowed(remote[&from].name.as_str())}
                else {cloudsync_base::extension_rules::plain_file(name)?};
            let (item, verify) =
                self.drive
                    .move_item(&remote[&from], parent_id(&self.drive, remote, &to)?, &wire)?;
            if verify && !item.folder {
                let mut digest = blake3::Hasher::new();
                let recorded_codec = baseline.get(&from).and_then(|b| b.stored_codec.as_deref());
                if non_plain_codec(recorded_codec) || self.transforms.is_some() {
                    download_decoded_to_writer(
                        &self.drive,
                        self.transforms.as_ref(),
                        recorded_codec,
                        None,
                        &to,
                        &item,
                        &mut digest,
                    )?;
                } else {
                    self.drive.download(&item, 0, item.size, &mut digest)?;
                }
                ensure!(
                    digest.finalize().to_hex().as_str() == local[&to].hash,
                    "OneDrive moved file changed"
                );
            }
            if item.folder {
                reparent(remote, &from, &to)?;
                reparent(old, &from, &to)?;
                reparent(baseline, &from, &to)?;
            }
            remote.remove(&from);
            remote.insert(to.clone(), item.clone());
            old.remove(&from);
            old.insert(to.clone(), item);
            let entry = baseline.remove(&from).context("missing rename baseline")?;
            let kind = if entry.folder {
                ItemKind::Dir
            } else {
                ItemKind::File
            };
            let size = entry.size;
            baseline.insert(to.clone(), entry);
            sync_protocol::emit_activity(&to, "move", kind, size, now_unix_secs());
        }
        Ok(())
    }

    fn merge(&self, path: &str, entry: &Entry, item: &Item, recorded_codec: Option<&str>) -> Result<Entry> {
        let (parent, name) = split(path);
        let prefix = if parent.is_empty() {
            String::new()
        } else {
            format!("{parent}/")
        };
        let conflict = format!(
            "{prefix}{} (OneDrive conflict {})",
            name.chars().take(90).collect::<String>(),
            cloudsync_base::model::new_id()
        );
        let mut meta = (None, None);
        let local_path = self.local.root_path().join(path);
        let mut merged = self.local.receive_conflict(
            path,
            entry,
            &conflict,
            (item.modified != 0).then_some(item.modified),
            |out| {
                meta = download_decoded_to_writer(
                    &self.drive,
                    self.transforms.as_ref(),
                    recorded_codec,
                    Some(&local_path),
                    path,
                    item,
                    out,
                )?;
                Ok(())
            },
        )?;
        merged.stored_codec = meta.0;
        merged.stored_size = meta.1;
        Ok(merged)
    }
}

fn reparent<T>(entries: &mut BTreeMap<String, T>, from: &str, to: &str) -> Result<()> {
    let prefix = format!("{from}/");
    let children: Vec<_> = entries
        .range(prefix.clone()..)
        .take_while(|(path, _)| path.starts_with(&prefix))
        .map(|(path, _)| path.clone())
        .collect();
    for child in children {
        let new = format!("{to}{}", &child[from.len()..]);
        let entry = entries.remove(&child).context("missing moved child")?;
        ensure!(
            entries.insert(new, entry).is_none(),
            "OneDrive move collision"
        );
    }
    Ok(())
}
