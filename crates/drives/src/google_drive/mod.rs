//! Native Drive v3 storage and two-way synchronization of ordinary files.
use cloudsync_base::{
    model::{Entry, Workspace},
    storage_config::Config,
    sync_protocol,
    sync_runtime::ControlFiles,
};
use anyhow::{ensure, Context, Result};
use http::Client;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub use store::Drive;
#[doc(hidden)]
pub use trash_observation::{
    forbid_account_wide_empty_trash, parse_scoped_native_trash_op, NativeTrashAuthorityPermit,
    NativeTrashCommitState, NativeTrashPermanentDeleteReceipt, NativeTrashRestoreReceipt,
    NativeTrashUnknownCommitRecord, NativeTrashUnknownCommitStore, ScopedNativeTrashOp,
};
#[cfg(test)]
use sync::sync_once;

mod changes;
mod http;
mod index;
mod key_check;
mod listing;
mod media;
#[cfg(windows)]
mod native_replace;
mod store;
mod sync;
mod trash_observation;
#[cfg(test)]
mod tests;
mod writes;

type Tree = BTreeMap<String, Item>;
const FOLDER: &str = "application/vnd.google-apps.folder";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: String,
    name: String,
    mime_type: String,
    version: String,
    trashed: bool,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    sha256_checksum: Option<String>,
    #[serde(default)]
    md5_checksum: Option<String>,
    #[serde(default)]
    drive_id: Option<String>,
    #[serde(default)]
    modified_time: Option<String>,
    #[serde(skip)]
    etag: Option<String>,
}
impl Item {
    fn folder(&self) -> bool {
        self.mime_type == FOLDER
    }
    fn unsupported(&self) -> bool {
        !self.folder() && self.mime_type.starts_with("application/vnd.google-apps.")
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Scope {
    root_id: String,
    drive_id: Option<String>,
}
/// Borrowed live registered driver observation; fields cannot be fabricated.
#[doc(hidden)]
pub struct OwnerObservation<'a>{workspace:&'a Workspace,scope:&'a Scope,account:&'a str,client:&'a Client}
impl OwnerObservation<'_>{
    #[doc(hidden)] #[inline]
    pub fn owner_history_advertisement(&self)->cloudsync_base::remote_history::HistoryTransportAdvertisement{self.client.history_transport_advertisement()}

    #[doc(hidden)] #[inline]
    pub fn owner_recycle_advertisement(&self)->cloudsync_base::remote_recycle::RecycleAdvertisement{self.client.recycle_advertisement()}
    /// Exact metadata-only native trash observation for a previously
    /// recorded object ID/version/parent. The app must separately match the
    /// prior durable logical/recycle membership; no group or lifecycle grant.
    #[doc(hidden)]
    pub fn observe_native_trash_member(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        object_id:&str,object_version:&str,parent_id:&str)->Result<cloudsync_base::remote_recycle::UnqualifiedNativeTrashMember>{
        self.authenticated_owner_observation(verified,config)?;
        let observed=self.client.observe_native_trash_member(self.scope,self.account,object_id,object_version,parent_id)?;
        verified.verify_workspace_readonly(self.workspace,config)?;
        Ok(observed)
    }
    /// Read-only scoped native trash listing strictly under the authenticated
    /// selected root (`scope.root_id`, `scope.drive_id`). Never enumerates
    /// account-wide trash or authorizes any mutation.
    #[doc(hidden)]
    pub fn list_selected_scope_trash(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config)->Result<Vec<cloudsync_base::remote_recycle::UnqualifiedNativeTrashMember>>{
        self.authenticated_owner_observation(verified,config)?;
        let items=self.client.list_selected_scope_trash(self.scope,self.account)?;
        verified.verify_workspace_readonly(self.workspace,config)?;
        Ok(items)
    }
    /// Native restore remains unqualified in production until real isolated
    /// Google Drive account evidence is established. Consumes the opaque
    /// single-use `NativeTrashAuthorityPermit` by value and holds before any
    /// provider or owner I/O (preserves 056f86dd).
    #[doc(hidden)]
    pub fn restore_native_trash_member(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        permit:NativeTrashAuthorityPermit,unknown_commit_store:&mut NativeTrashUnknownCommitStore)->Result<NativeTrashRestoreReceipt>{
        let _=(verified,config,permit,unknown_commit_store);
        anyhow::bail!("Google Drive native recycle restoration unqualified; no provider request or mutation")
    }
    /// Native permanent deletion remains unqualified in production until real
    /// isolated Google Drive account evidence is established. Consumes the
    /// opaque single-use `NativeTrashAuthorityPermit` by value and holds before
    /// any provider or owner I/O (preserves 056f86dd). Never call `emptyTrash`.
    #[doc(hidden)]
    pub fn permanently_delete_native_trash_member(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        permit:NativeTrashAuthorityPermit,unknown_commit_store:&mut NativeTrashUnknownCommitStore)->Result<NativeTrashPermanentDeleteReceipt>{
        let _=(verified,config,permit,unknown_commit_store);
        anyhow::bail!("Google Drive native recycle permanent deletion unqualified; no provider request or mutation")
    }
    #[doc(hidden)]
    pub fn authenticated_owner_observation(&self,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config)->Result<(&Workspace,String)>{
        verified.require_cloudsync()?;verified.verify_workspace_readonly(self.workspace,config)?;
        ensure!(config.backend=="google-drive"&&config.options.get("root_id")==Some(&self.scope.root_id)&&config.options.get("drive_id")==self.scope.drive_id.as_ref(),"Google Drive authenticated scope differs");
        Ok((self.workspace,index::Index::inspect_authenticated_config_scope(self.workspace,self.scope,self.account)?))
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
}

// Howard Hinnant's proleptic Gregorian calendar conversions (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Format Unix epoch nanoseconds as an RFC 3339 UTC timestamp with millisecond precision
/// (matching Google Drive API v3's `modifiedTime` wire representation).
pub(super) fn format_rfc3339(nanos: u64) -> Option<String> {
    if nanos == 0 {
        return None;
    }
    let secs = nanos / 1_000_000_000;
    let millis = (nanos % 1_000_000_000) / 1_000_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z"
    ))
}

pub(super) fn format_system_time_rfc3339(time: SystemTime) -> Option<String> {
    let nanos = time
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .min(u64::MAX as u128) as u64;
    format_rfc3339(nanos)
}

/// Strictly parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into `SystemTime`.
#[doc(hidden)] pub fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !matches!(b[10], b'T' | b't') {
        return None;
    }
    let digit2 = |i: usize| -> Option<u32> {
        let a = b.get(i)?.checked_sub(b'0')?;
        let c = b.get(i + 1)?.checked_sub(b'0')?;
        (a <= 9 && c <= 9).then_some(u32::from(a) * 10 + u32::from(c))
    };
    let year = i64::from(digit2(0)?) * 100 + i64::from(digit2(2)?);
    let month = digit2(5)?;
    let day = digit2(8)?;
    let hour = digit2(11)?;
    let min = digit2(14)?;
    let sec = digit2(17)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let mut pos = 19;
    let mut nanos: u32 = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        let mut scale = 100_000_000u32;
        while let Some(&ch) = b.get(pos) {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                nanos += u32::from(ch - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        let frac_len = pos - start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
    }
    let offset_secs: i64 = match b.get(pos)? {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            if pos + 6 != b.len() || b[pos + 3] != b':' {
                return None;
            }
            let oh = digit2(pos + 1)?;
            let om = digit2(pos + 4)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let mag = i64::from(oh) * 3_600 + i64::from(om) * 60;
            if *sign == b'+' {
                mag
            } else {
                -mag
            }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?
        .checked_sub(offset_secs)?;
    if total_secs < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::new(total_secs as u64, nanos))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    local: Entry,
    remote: Item,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stored_codec: Option<String>,
}

impl Item {
    // GET may include a transport validator not present in files.list.
    fn same(&self, other: &Self) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.version == other.version
            && self.parents == other.parents
            && self.drive_id == other.drive_id
            && self.trashed == other.trashed
            && self.modified_time == other.modified_time
            && self.same_content(other)
    }
    fn same_content(&self, other: &Self) -> bool {
        self.mime_type == other.mime_type
            && self.size == other.size
            && self.sha256_checksum == other.sha256_checksum
            && self.md5_checksum == other.md5_checksum
    }
}

fn connect(config: &Config) -> Result<(Client, Scope, String)> {
    let client = Client::new(config)?;
    let account = client.account_id()?;
    let root = client.get(
        config
            .options
            .get("root_id")
            .context("missing Drive root")?,
    )?;
    let drive_id = config.options.get("drive_id").cloned();
    ensure!(
        root.folder() && !root.trashed && root.drive_id == drive_id,
        "Google Drive root is unavailable or belongs to another drive"
    );
    Ok((
        client,
        Scope {
            root_id: root.id,
            drive_id,
        },
        account,
    ))
}

/// Remote storage quota returned by Google Drive API v3 (`about.storageQuota`).
///
/// For personal My Drive accounts with a positive `limit`, `free_bytes` is
/// computed as `limit.saturating_sub(usage)` using total account `usage` (not
/// `usageInDrive`), so over-quota accounts report `free_bytes = Some(0)` and
/// always satisfy `free == total.saturating_sub(used)`.
///
/// For unlimited Google Workspace My Drive accounts (`limit` absent or `"0"`),
/// `total_bytes` and `free_bytes` are `None` while `used_bytes` reports
/// `storageQuota.usage` without fabricating a total.
///
/// For Shared Drives (`options.drive_id` configured), Google Drive's
/// `/drive/v3/about?fields=storageQuota` only reports the user's personal
/// My Drive quota, never the Shared Drive's quota; `is_shared_drive` is `true`
/// and all byte counts are `None`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub drive_used_bytes: Option<u64>,
    pub trash_bytes: Option<u64>,
    pub is_shared_drive: bool,
}

/// Probe the selected folder and credentials without creating a test object.
pub fn test_connection(config: &Config) -> Result<()> {
    let (client, scope, _) = connect(config)?;
    client.check_listing(&scope)
}

/// Query remote storage quota via `GET /drive/v3/about?fields=storageQuota`.
pub fn storage_usage(config: &Config) -> Result<QuotaUsage> {
    let client = Client::new(config)?;
    let is_shared_drive = config.options.contains_key("drive_id");
    client.storage_usage(is_shared_drive)
}

/// One pass. Nothing is transferred before the encryption key was checked.
fn checked_pass(
    client:&Client,w:&Workspace,scope:&Scope,account:&str,
    transforms:Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>,
    delete_local:bool,delete_remote:bool,review:&mut cloudsync_base::sync_decision::Review,registered:bool,
    key_gate:&mut cloudsync_base::content_key_check::KeyGate,
    empty_file_guard:&mut cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
)->Result<()>{
    if !key_gate.checked(){
        let index=index::Index::open_for_sync(w,scope,account,registered)?;
        key_gate.check(w,"Google Drive",&key_check::Stored{client,index:&index},transforms)?;
    }
    sync::sync_with_review_and_transforms_guarded(client,w,scope,account,transforms,delete_local,delete_remote,review,registered,empty_file_guard)
}

impl Drive {
    /// Persists the Drive `startPageToken` cursor and cached remote tree in
    /// the local index so steady-state passes apply `changes.list` deltas
    /// natively, with automatic fail-closed fallback to full tree inventory
    /// on initial bind, expired/invalid tokens, structural folder changes, or
    /// periodic verification.
    pub fn run(
        self,
        root: &Path,
        state: &Path,
        once: bool,
        interval: u64,
        delete_local: bool,
        delete_remote: bool,
    ) -> Result<()> {
        self.run_with_storage(root, state, None, once, interval, delete_local, delete_remote)
    }
    pub fn run_with_storage(
        self,
        root: &Path,
        state: &Path,
        storage: Option<&Path>,
        once: bool,
        interval: u64,
        delete_local: bool,
        delete_remote: bool,
    ) -> Result<()> {
        ensure!((1..=86400).contains(&interval),"Google Drive interval must be 1..86400 seconds");
        if let Some(path)=storage{Config::read(path)?.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;}
        let w=Workspace::open(root,state)?;
        self.run_with_workspace(w,storage,once,interval,delete_local,delete_remote,false,|_|Ok(()),|_,_|Ok(false))
    }
    /// Production registered sync consumes the gate's exact acquired owner.
    pub fn run_owned_with_storage(
        self,w:Workspace,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        storage:Option<&Path>,once:bool,interval:u64,delete_local:bool,delete_remote:bool,
    )->Result<()>{
        self.run_owned_with_storage_and_callback(w,verified,config,storage,once,interval,delete_local,delete_remote,|_|Ok(()),|_,_|Ok(false))
    }
    #[doc(hidden)]
    pub fn run_owned_with_storage_and_callback<T,S,F>(self,w:Workspace,verified:&impl cloudsync_base::processor_family::VerifiedWorkspaceFamily,config:&Config,
        storage:Option<&Path>,once:bool,interval:u64,delete_local:bool,delete_remote:bool,start:S,owner:F)->Result<()> where S:FnOnce(&tokio::sync::mpsc::Sender<()>)->Result<T>,F:for<'a> FnMut(&mut T,OwnerObservation<'a>)->Result<bool>{
        ensure!((1..=86400).contains(&interval),"Google Drive interval must be 1..86400 seconds");
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        verified.require_cloudsync()?;
        verified.verify_workspace(&w,config)?;
        self.verify_family_destination(config)?;
        // A genuine new enrollment is the only initialization permit. Once
        // created, every normal pass/reload uses existing-only shared recovery.
        drop(index::Index::open_owned(&w,&self.scope,&self.account,verified.was_fresh_enrollment())?);
        self.run_with_workspace(w,storage,once,interval,delete_local,delete_remote,true,start,owner)
    }
    fn run_with_workspace<T,S,F>(
        self,w:Workspace,storage:Option<&Path>,once:bool,interval:u64,delete_local:bool,delete_remote:bool,registered:bool,start:S,mut owner:F,
    )->Result<()> where S:FnOnce(&tokio::sync::mpsc::Sender<()>)->Result<T>,F:for<'a> FnMut(&mut T,OwnerObservation<'a>)->Result<bool>{
        ensure!(
            (1..=86400).contains(&interval),
            "Google Drive interval must be 1..86400 seconds"
        );
        let Drive {
            client,
            scope,
            account,
            mut transforms,
            mut key_gate,
        } = self;
        if transforms.is_none() {
            if let Some(storage_path) = storage {
                let cfg = Config::read(storage_path)?;
                transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
                    Some(storage_path),
                    &cfg.backend,
                    &cfg.options,
                    &cfg.credentials,
                )?
                .map(std::sync::Arc::new);
            }
        }
        let mut reloader = cloudsync_base::storage_transforms::TransformReloader::new(w.state.clone(), storage.map(Path::to_path_buf));
        let mut badges = cloudsync_base::storage_transforms::ExplorerBadgeCache::default();
        let (local_tx, mut local_rx) = cloudsync_base::observer::wake_channel();
        let mut owner_state=start(&local_tx)?;
        let observer = if once {
            None
        } else {
            match cloudsync_base::observer::Observer::start(&w.root, move || {
                let _ = local_tx.try_send(());
            }) {
                Ok(o) => Some(o),
                Err(error) => {
                    eprintln!("Google Drive local filesystem watcher unavailable ({error:#}); using interval polling");
                    None
                }
            }
        };
        let controls = ControlFiles::new(&w.state);
        let mut review = cloudsync_base::sync_decision::Review::default();
        let mut auto_repair = cloudsync_base::sync_autorepair::AutoRepair::new("google-drive", w.state.clone());
        let mut backoff = cloudsync_base::sync_runtime::RetryBackoff::new(Duration::from_secs(300));
        let mut pending_audit = cloudsync_base::cloud_native::PendingAuditScheduler::new();
        let mut audit_startup_done = false;
        let mut paused = false;
        let mut token = None;
        let mut last_error = false;
        let mut badges_dirty = true;
        let mut empty_file_guard = cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new();
        loop {
            w.verify()?;
            if controls.take_stop()? {
                ensure!(!once, "Google Drive sync stopped before the requested pass");
                return Ok(());
            }
            if registered&&!once { let _=owner(&mut owner_state,OwnerObservation{workspace:&w,scope:&scope,account:&account,client:&client})?; }
            let active = controls.pause_active()?;
            ensure!(!once || !active, "Google Drive sync is paused");
            if paused != active {
                paused = active;
                sync_protocol::emit_sync_paused(active);
            }
            if !paused {
                if !once {
                    controls.take_sync(false)?;
                    local_rx.clear();
                    if let Some(obs) = &observer {
                        let _ = obs.take(false);
                    }
                    if interval > 5 && token.is_none() {
                        token = client.start_token(&scope).ok();
                    }
                }
                sync_protocol::emit_sync_start();
                if !once { review.begin(&w.root,&w.state,observer.as_ref()); }
                if let Ok(Some(prepared)) = reloader.prepare_reload() {
                    let cfg = &prepared.config;
                    match cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(storage, &cfg.backend, &cfg.options, &cfg.credentials) {
                        Ok(next) => {
                            let admitted = index::Index::open_for_sync(&w, &scope, &account,registered).and_then(|index| cloudsync_base::content_key_check::admit(&w, "Google Drive", &key_check::Stored { client: &client, index: &index }, next.as_ref(), false));
                            match admitted {
                                Ok(()) => { transforms = next.map(std::sync::Arc::new); badges.clear(); badges_dirty = true; reloader.confirm_reload(prepared); eprintln!("Google Drive transparent preprocessor policy hot-reloaded."); }
                                Err(e) => eprintln!("Google Drive transform reload skipped: {e:#}"),
                            }
                        }
                        Err(e) => eprintln!("Google Drive transform reload skipped: {e:#}"),
                    }
                }
                let mut result = checked_pass(&client, &w, &scope, &account, transforms.as_deref(), delete_local, delete_remote, &mut review,registered,&mut key_gate,&mut empty_file_guard);
                let mut auto_retries = 0u32;
                while let Err(ref e) = result {
                    if once || auto_retries >= 3 || cloudsync_base::upload_source::is_deferred(e.as_ref()) {
                        break;
                    }
                    let delay = match auto_repair.plan(e) {
                        cloudsync_base::sync_autorepair::RepairDecision::RetryAfter { kind, delay } => {
                            match kind {
                                cloudsync_base::sync_autorepair::ErrorKind::AuthExpired => {
                                    client.invalidate_cached_token();
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::StaleRemoteCursor => {
                                    token = None;
                                    if let Ok(idx) = index::Index::open_for_sync(&w, &scope, &account,registered) {
                                        let _ = idx.clear_change_state();
                                    }
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                                | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                                | cloudsync_base::sync_autorepair::ErrorKind::TransientRemoteNotFound
                                | cloudsync_base::sync_autorepair::ErrorKind::MultipartOrUploadContention => {
                                    token = None;
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::ConfigOrTransformDrift => {
                                    if let Some(path) = storage {
                                        if let Ok(mut cfg) = Config::read(path) {
                                            let _ = cloudsync_base::sync_autorepair::auto_repair_storage_config(path, Some(&w.state), &mut cfg);
                                        }
                                    }
                                    if let Ok(Some(prepared)) = reloader.prepare_reload() {
                                        let cfg = &prepared.config;
                                        if let Ok(next) = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(storage, &cfg.backend, &cfg.options, &cfg.credentials) {
                                            let admitted = index::Index::open_for_sync(&w, &scope, &account,registered).and_then(|index| cloudsync_base::content_key_check::admit(&w, "Google Drive", &key_check::Stored { client: &client, index: &index }, next.as_ref(), false));
                                            if admitted.is_ok() {
                                                transforms = next.map(std::sync::Arc::new);
                                                badges.clear();
                                                badges_dirty = true;
                                                reloader.confirm_reload(prepared);
                                            }
                                        }
                                    }
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::CloudProviderOrShellDrift => {
                                    badges.clear();
                                    badges_dirty = true;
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
                    result = checked_pass(&client, &w, &scope, &account, transforms.as_deref(), delete_local, delete_remote, &mut review,registered,&mut key_gate,&mut empty_file_guard);
                }
                match result {
                    Ok(()) => {
                        last_error = false;
                        backoff.record_ok();
                        auto_repair.record_ok();
                        if cfg!(windows) && badges_dirty && cloudsync_base::cloud_native::owned_root(&w.root).unwrap_or(false) {
                            if let (Ok(rules), Ok(idx)) = (cloudsync_base::exclusions::Rules::read(&w.state), index::Index::open_for_sync(&w, &scope, &account,registered)) {
                                if let Ok(base) = idx.load() {
                                    for (p, rec) in &base {
                                        if let Ok(full) = w.path(p) {
                                            if rules.excludes(p) {
                                                badges.update(&full, 0);
                                                continue;
                                            }
                                            let mask = if rec.local.kind == "dir" {
                                                transforms.as_deref().and_then(|t| t.policy().resolve_directory(p).ok()).map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false)).unwrap_or(0)
                                            } else {
                                                cloudsync_base::storage_transforms::mask_from_codec_for_path(p, rec.stored_codec.as_deref(), false, false, false)
                                            };
                                            badges.update(&full, mask);
                                        }
                                    }
                                    badges_dirty = false;
                                }
                            }
                        }
                        sync_protocol::emit_sync_ok();
                        #[cfg(windows)]
                        if !audit_startup_done && cloudsync_base::cloud_native::owned_root(&w.root).unwrap_or(false) {
                            audit_startup_done = true;
                            if let (Ok(rules), Ok(idx)) = (cloudsync_base::exclusions::Rules::read(&w.state), index::Index::open_for_sync(&w, &scope, &account,registered)) {
                                if let Ok(base) = idx.load() {
                                    let _ = cloudsync_base::cloud_native::audit_pending_generic(
                                        "google-drive", &w.root, &rules, &mut pending_audit, true,
                                        |rel| base.get(rel).filter(|r| r.local.kind == "file").map(|r| r.local.clone()),
                                        |rel| base.get(rel).map(|r| cloudsync_base::storage_transforms::mask_from_codec_for_path(rel, r.stored_codec.as_deref(), false, false, false)).unwrap_or(0),
                                        |rel| transforms.as_deref().and_then(|t| t.policy().resolve_directory(rel).ok()).map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false)).unwrap_or(0),
                                        cloudsync_base::cloud_native::settle_synced_directory_now,
                                    );
                                }
                            }
                        }
                    }
                    Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref()) => {
                        if once { return Err(e); }
                        last_error = false;
                        backoff.record_ok();
                        auto_repair.record_ok();
                        cloudsync_base::upload_source::emit_sync_deferred();
                    }
                    Err(e) if once || cloudsync_base::content_key_check::is_mismatch(&e) => return Err(e),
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
            let wait_started = Instant::now();
            let mut wait_dur = if paused {
                Duration::from_secs(interval)
            } else {
                backoff.next_wait(Duration::from_secs(interval))
            };
            if !paused {
                if let Some(due) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::next_due_delay(&w.state) {
                    wait_dur = wait_dur.min(due.max(Duration::from_millis(250)));
                }
            }
            let until = wait_started + wait_dur;
            let mut poll = wait_started + Duration::from_secs(5);
            while Instant::now() < until
                && !controls.stop_pending()?
                && (paused || (!review.requested() && !controls.sync_pending()? && !cloudsync_base::storage_transforms::policy_reload_pending(&w.state)))
            {
                if controls.pause_active()? != paused {
                    break;
                }
                #[cfg(windows)]
                if !paused && !last_error && pending_audit.should_run(Instant::now()) && cloudsync_base::cloud_native::owned_root(&w.root).unwrap_or(false) {
                    if let (Ok(rules), Ok(idx)) = (cloudsync_base::exclusions::Rules::read(&w.state), index::Index::open_for_sync(&w, &scope, &account,registered)) {
                        if let Ok(base) = idx.load() {
                            if cloudsync_base::cloud_native::audit_pending_generic(
                                "google-drive", &w.root, &rules, &mut pending_audit, false,
                                |rel| base.get(rel).filter(|r| r.local.kind == "file").map(|r| r.local.clone()),
                                |rel| base.get(rel).map(|r| cloudsync_base::storage_transforms::mask_from_codec_for_path(rel, r.stored_codec.as_deref(), false, false, false)).unwrap_or(0),
                                |rel| transforms.as_deref().and_then(|t| t.policy().resolve_directory(rel).ok()).map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false)).unwrap_or(0),
                                cloudsync_base::cloud_native::settle_synced_directory_now,
                            ).needs_resync { break; }
                        }
                    }
                }
                if !paused && Instant::now() >= poll {
                    if let Some(previous) = token.take() {
                        match client.changed(&scope, &previous) {
                            Ok((changed, next)) => {
                                token = Some(next);
                                if changed {
                                    break;
                                }
                            }
                            Err(e) => eprintln!(
                                "Google Drive changes unavailable, using scheduled scans: {e:#}"
                            ),
                        }
                    }
                    poll = Instant::now() + Duration::from_secs(5);
                }
                let signaled = local_rx.wait(Duration::from_millis(250));
                if signaled&&registered&&owner(&mut owner_state,OwnerObservation{workspace:&w,scope:&scope,account:&account,client:&client})?&&!paused { break; }
                if signaled
                    && !paused
                    && (!last_error || wait_started.elapsed() >= Duration::from_secs(2))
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
                    if drive_has_local_change(&w, &scope, &account, scan) {
                        break;
                    }
                }
            }
        }
    }
}

fn drive_has_local_change(
    w: &Workspace,
    scope: &Scope,
    account: &str,
    scan: cloudsync_base::observer::Scan,
) -> bool {
    use cloudsync_base::observer::Scan;
    match scan {
        Scan::Unchanged => false,
        Scan::Full(_) => true,
        Scan::Paths(paths) => {
            let Ok(rules) = cloudsync_base::exclusions::Rules::read(&w.state) else { return true; };
            let Ok(index) = index::Index::open(w, scope, account) else { return true; };
            for (path, _) in paths {
                if rules.excludes(&path) {
                    continue;
                }
                let Ok(full) = w.path(&path) else { return true; };
                // O(1) point lookup instead of loading all 10M baseline rows per event.
                let base_row = match index.get(&path) {
                    Ok(r) => r,
                    Err(_) => return true,
                };
                match std::fs::symlink_metadata(&full) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if base_row.is_some() {
                            return true;
                        }
                    }
                    Err(_) => return true,
                    Ok(meta) => {
                        let Some(record) = base_row.as_ref() else { return true; };
                        let is_dir = meta.is_dir();
                        if is_dir != (record.local.kind == "dir") {
                            return true;
                        }
                        if !is_dir {
                            match w.inspect_by_time(&path, &record.local) {
                                Ok(entry) if record.local.same(&entry) => {}
                                _ => return true,
                            }
                        }
                    }
                }
            }
            false
        }
    }
}

#[cfg(test)]
mod rfc3339_tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_leap_year_validation() {
        assert_eq!(format_rfc3339(0), None);
        let ts = "2024-02-29T23:59:59.123Z";
        let parsed = parse_rfc3339(ts).unwrap();
        let nanos = parsed.duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
        assert_eq!(format_rfc3339(nanos).as_deref(), Some(ts));

        let with_offset = parse_rfc3339("2026-06-15T10:30:00+02:00").unwrap();
        let utc = parse_rfc3339("2026-06-15T08:30:00.000Z").unwrap();
        assert_eq!(with_offset, utc);

        let neg_offset = parse_rfc3339("2026-06-15T03:30:00-05:00").unwrap();
        assert_eq!(neg_offset, utc);

        for invalid in [
            "",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-00-01T00:00:00Z",
            "2024-01-32T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00+25:00",
            "1969-12-31T23:59:59Z",
            "2024-01-01 00:00:00Z",
        ] {
            assert!(
                parse_rfc3339(invalid).is_none(),
                "expected invalid RFC 3339: {invalid}"
            );
        }
    }
}
