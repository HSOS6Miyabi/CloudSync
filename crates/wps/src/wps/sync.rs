//! Bidirectional, ID-aware WPS Cloud Drive synchronization.
//!
//! WPS has no endpoint that accepts CloudSync's native protocol, and its
//! folders may already contain user data. This engine therefore keeps a local
//! SQLite baseline of WPS file identities plus last-synced local content hashes:
//! * remote/cloud changes are discovered by complete, paginated listings and
//!   WPS revision fields (`fver`, `mtime`, `fsize`, `fsha`);
//! * local changes use CloudSync's BLAKE3 entry hashes with an mtime/size cache;
//! * only one-sided changes apply automatically;
//! * the Windows desktop groups concurrent file edits for review. Keeping both
//!   preserves the cloud name and uploads a local conflict copy next pass;
//! * roots are pinned by numeric IDs so changing a display name cannot redirect
//!   a destructive operation. Root containers are never renamed or deleted.

#[doc(hidden)] pub mod media_observation;
mod remote_delete;
mod remote_original_receipt;
mod remote_namespace;
mod folder_moves;
pub(super) use remote_namespace::FolderMoveUnconfirmed;
mod management_metadata;
mod replaced_versions;
pub use replaced_versions::{replaced_versions, ReplacedVersion};
use replaced_versions::{retained_copy_path, stop_here, OldFile, OwnVersion, RetainedCompletion};
mod upload_confirmation;
mod transfer_intent;
mod retained;
mod conflict_review;
mod transfers;
use upload_confirmation::{MetadataMismatch, UploadAttempt};
#[cfg(windows)]
mod local_replace;
#[cfg(windows)]
mod replacement_recovery;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use replaced_versions::stop_after as stop_replacement_after;
use wps365_sdk::client::{TransferProgress, WpsClient, WpsFile, WpsIdentity, WpsSpace};
use cloudsync_base::transfer::explorer::{Direction,ExplorerPlan};
use cloudsync_engine::cloud::{self, wps_placeholder_at, WpsCloud};
use cloudsync_base::exclusions::Rules;
use cloudsync_base::model::{self, Entry, Entries, Workspace};
use cloudsync_store::remote_store::Config;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) use cloudsync_engine::wps_index_path::{verify_index_path,verify_wps_path};
pub use cloudsync_engine::wps_contract::{permits_processor_rule};
#[cfg(windows)] use cloudsync_engine::wps_index_path::audit_native_replacement_scan_leaf;
mod recycle_restore;
#[cfg(test)]
mod recycle_read_tests;
#[cfg(all(test, windows))]
mod live_block_test;
#[cfg(any(debug_assertions, all(test, windows)))]
mod probe_block;

#[cfg(all(test,windows,debug_assertions,feature="owned-wps-recycle-fixture"))]
pub(crate) fn audit_fixture_restore(
    db:&mut Connection,
    owner:&crate::wps_local_recycle_host_adapter::QualifiedLocalRecycle,
    remote:&WpsFile,nonce:&str,digest:&str,
)->Result<()>{
    recycle_restore::audit_round_trip(db,owner,remote,nonce,digest)
}

#[cfg(all(test,windows,debug_assertions,feature="owned-wps-recycle-fixture"))]
pub(crate) fn check_fixture_shield(db:&Connection,path:&str,restored:bool)->Result<()>{
    let shield=LocalRecycleShield::load(db)?;
    ensure!(shield.direct.contains(path)&&shield.direct.len()==1,"original path no longer protected");
    ensure!(recycle_restore::check_history(db)?==restored,"unexpected restore history state");
    Ok(())
}

#[cfg(all(windows, debug_assertions))]
mod probe_exe;
#[cfg(all(windows, debug_assertions))]
pub use probe_exe::probe_executable_sync;
#[cfg(debug_assertions)]
mod probe_pair;
#[cfg(debug_assertions)]
pub use probe_pair::{probe_sync_large,probe_sync_pair,probe_sync_revision};

const MAX_REMOTE_NODES: usize = 20_000_000;
const MAX_DEPTH: usize = 96;

// A missing workspace fingerprint cannot establish the transform provenance
// of an existing upload journal, whether pending or previously confirmed.
// The old pathless raw shortcuts remain for legacy clients only. Even a
// currently all-Off explicit rule set requires the path-aware SDK contract.
fn pathless_ordinary_transfer_shortcut(transform_active:bool,explicit_rules:bool)->bool{
 !transform_active&&!explicit_rules
}
fn missing_transform_fingerprint_has_history(db:&Connection)->Result<bool>{
    let kind:Option<String>=db.query_row("SELECT type FROM sqlite_master WHERE name='wps_upload_revision' COLLATE NOCASE",[],|r|r.get(0)).optional()?;
    Ok(match kind.as_deref(){
        None=>false,
        Some("table")=>db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision)",[],|r|r.get::<_,i64>(0))?!=0,
        Some(_)=>true,
    })
}

/// A corrupt index cannot list its unfinished transfers. A file that may belong
/// to one, or a place that cannot be checked for one, is a hold.
fn index_rebuild_safety(w:&Workspace,durable_block_evidence:impl FnOnce()->Result<bool>)->cloudsync_base::db_recovery::RebuildSafety{
    // Unknown/inaccessible entries are not an empty proof. Retain the upstream
    // staging protection and the independent no-copy metadata/session authority.
    let absent_or_empty=|path:&Path|match fs::read_dir(path){
        Ok(mut entries)=>entries.next().is_none(),
        Err(e)=>e.kind()==std::io::ErrorKind::NotFound,
    };
    let no_history=absent_or_empty(&w.state.join("wps-upload-history-v1"));
    let no_source_journal=absent_or_empty(&w.state.join("wps-upload-source-v2"));
    let no_legacy_cache=fs::symlink_metadata(w.state.join("wps-block-cache.json"))
        .is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
    if no_history&&no_source_journal&&no_legacy_cache&&!durable_block_evidence().unwrap_or(true){
        cloudsync_base::db_recovery::staged_work_safety(&w.work,&w.state)
    }else{
        cloudsync_base::db_recovery::RebuildSafety::HoldFailClosed("pending or unverifiable WPS upload/block journal evidence")
    }
}
/// Value of `has_encrypted_files_v1` after undecodable rows were dropped. Every
/// reader takes any value other than `0` as encrypted. It stays for good: the
/// files behind those rows may still be stored under the current key.
const ENCRYPTION_UNKNOWN:&str="unknown";
fn dropped_undecodable_rows(db:&Connection)->Result<bool>{
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key='has_encrypted_files_v1' AND value=?1)",[ENCRYPTION_UNKNOWN],|r|r.get(0))?)
}
fn encrypted_rows_may_exist(db:&Connection)->Result<bool>{
    if dropped_undecodable_rows(db)?{return Ok(true);}
    let mut query=db.prepare("SELECT data FROM wps_base")?;
    let mut rows=query.query([])?;
    while let Some(row)=rows.next()?{
        if serde_json::from_str::<Baseline>(&row.get::<_,String>(0)?).map_or(true,|b|b.may_be_encrypted()){return Ok(true);}
    }
    Ok(false)
}
/// Shown to the user. Keep the "WPS encryption key" start and at most 240
/// characters, see `startup::safe_error_detail`.
const KEY_CHANGE_REFUSED:&str="WPS encryption key changed, but this workspace has or may have files stored with the original key. They would become unreadable, so sync is stopped. Restore the original key, or use a new workspace for the new key.";
/// Two keys in one workspace would leave files that neither key can read alone.
fn key_change_refused(db:&Connection,previous:Option<&str>,next:Option<&str>)->Result<bool>{
    match (previous,next){
        (Some(previous),Some(next)) if previous!=next=>encrypted_rows_may_exist(db),
        _=>Ok(false),
    }
}
/// Load the readable baseline and record whether encrypted files may exist.
/// A row that no longer decodes is dropped and its path compared as new. What it
/// described is then unknown, and every later start sees only the survivors, so
/// this evidence is only ever raised here, never lowered.
fn load_baseline_rows(db:&mut Connection,state:&Path,binding:&str,key_fp:Option<String>)->Result<BTreeMap<String,Baseline>>{
    let mut baseline = BTreeMap::new();
    let mut corrupt_rows: Vec<String> = Vec::new();
    let mut encrypted = cloudsync_base::db_recovery::lkg_encryption_evidence(state)
        || db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key='has_encrypted_files_v1' AND value<>'0')", [], |r| r.get(0))?;
    {
        let mut query = db.prepare("SELECT path,data FROM wps_base ORDER BY path")?;
        let rows = query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (path, data) = row?;
            match serde_json::from_str::<Baseline>(&data) {
                Ok(item) => {
                    // A workspace that never had a key has nothing encrypted.
                    encrypted |= if key_fp.is_some() {
                        item.may_be_encrypted()
                    } else {
                        item.stored_codec.as_deref().is_some_and(|c| c.contains("crypt"))
                    };
                    baseline.insert(path, item);
                }
                Err(_) => {
                    corrupt_rows.push(path);
                }
            }
        }
    }
    encrypted |= !corrupt_rows.is_empty();
    let unknown = !corrupt_rows.is_empty() || dropped_undecodable_rows(db)?;
    // One transaction: a crash must not drop the rows and leave the old flag.
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO wps_meta VALUES('has_encrypted_files_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [if unknown { ENCRYPTION_UNKNOWN } else if encrypted { "1" } else { "0" }],
    )?;
    for path in &corrupt_rows {
        tx.execute("DELETE FROM wps_base WHERE path=?1", [path])?;
    }
    tx.commit()?;
    if !corrupt_rows.is_empty() {
        cloudsync_base::sync_protocol::emit_auto_repair("wps-index", "dropped-corrupt-baseline-rows", true, &format!("count={}", corrupt_rows.len()));
    }
    cloudsync_base::db_recovery::save_lkg_meta(
        state,
        &cloudsync_base::db_recovery::LkgMeta {
            backend: "wps".into(),
            binding_digest: Some(binding.to_owned()),
            has_encrypted_files: encrypted,
            crypt_key_fingerprint: key_fp,
            updated_at_unix: 0,
        },
    );
    Ok(baseline)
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

// New explicit deletion policies are distinct from the legacy bool contract.
// Old profiles with no mode keys retain original meaning and serialization.
// Active mode support is capability-gated before Workspace/account startup.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum ExplicitDeleteMode{Off,Recycle,Permanent}
// Separate, versioned, fail-closed descriptor; do not add keys to the
// existing normal CLI capabilities or Options serde schema. A future owner
// may explicitly request a fresh qualified descriptor, not synthesize it
// from a configured mode, provider brand, or generic Windows file support.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
pub(crate) struct WpsRecycleCapabilitiesV1{
    schema:u8,provider:&'static str,explicit_off:bool,
    local_recycle_exact:bool,remote_recycle_exact:bool,
    recycle_restore_exact:bool,remote_permanent_exact:bool,
    restore_status:&'static str,
}
pub(crate) fn wps_recycle_capabilities_v1()->WpsRecycleCapabilitiesV1{
    WpsRecycleCapabilitiesV1{schema:1,provider:"wps",explicit_off:true,
        local_recycle_exact:false,remote_recycle_exact:false,recycle_restore_exact:false,
        remote_permanent_exact:false,restore_status:"unsupported"}
}
// Final mutation routing is independent of the planner. An explicit recycle
// request can never reach the legacy permanent-unlink branch. Off also rejects
// a stale/internal delete action before opening any path or changing baseline.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum LocalDeleteDispatch{LegacyPermanent,RecycleOnly}
fn local_delete_dispatch(enabled:bool,explicit_recycle:bool,placeholder:bool)->Result<LocalDeleteDispatch>{
    ensure!(enabled,"WPS local deletion is disabled; file retained");
    if explicit_recycle{
        ensure!(!placeholder,"WPS local recycle of cloud placeholders is not qualified");
        Ok(LocalDeleteDispatch::RecycleOnly)
    }else{Ok(LocalDeleteDispatch::LegacyPermanent)}
}
#[cfg(test)]
#[test]
fn local_delete_dispatch_never_downgrades_recycle_or_disabled_policy(){
    for enabled in [false,true]{for recycle in [false,true]{for placeholder in [false,true]{
        let actual=local_delete_dispatch(enabled,recycle,placeholder);
        match (enabled,recycle,placeholder){
            (false,_,_)|(true,true,true)=>assert!(actual.is_err()),
            (true,true,false)=>assert_eq!(actual.unwrap(),LocalDeleteDispatch::RecycleOnly),
            (true,false,_)=>assert_eq!(actual.unwrap(),LocalDeleteDispatch::LegacyPermanent),
        }
    }}}
}
fn explicit_delete_mode(config:&Config,key:&str,legacy_key:&str)->Result<Option<ExplicitDeleteMode>>{
    let Some(value)=config.options.get(key) else{return Ok(None)};
    ensure!(!config.options.contains_key(legacy_key),
        "WPS deletion policy is unsupported by this version; ambiguous explicit mode and legacy flag");
    let mode=match value.as_str(){
        "off"=>ExplicitDeleteMode::Off,
        "recycle"=>ExplicitDeleteMode::Recycle,
        "permanent"=>ExplicitDeleteMode::Permanent,
        _=>bail!("WPS deletion policy is unsupported by this version; unrecognized explicit mode"),
    };
    // Off has no deletion side effect and may be selected now. A future actual
    // local recycling adapter requires a qualified native owner, durable intent
    // and observed per-item receipt. Remote recycle/restore and purge require
    // qualified selected-object identity and durable one-attempt semantics.
    // An explicit active choice must never fall back to an old bool operation.
    // Until actual owner-bound recycle/restore proof exists, report and
    // enforce the same closed capability. In particular, documented normal
    // batch/delete does not establish exact original-object restoration.
    let capabilities=wps_recycle_capabilities_v1();
    ensure!(mode==ExplicitDeleteMode::Off&&capabilities.explicit_off,
        "WPS deletion policy is unsupported by this version; requested active mode is not qualified");
    Ok(Some(mode))
}

impl Options {
    pub fn from_config(config: &Config) -> Result<Self> {
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        ensure!(!config.options.contains_key("wps_fresh_path_policy_readonly_v1"),
            "WPS fresh path-policy proof uses its explicit read-only admission route, not ordinary sync");
        // Validate explicit per-path transform rules JSON syntax while allowing
        // active rules in normal WPS sync. Each baseline row records its own
        // `stored_codec` (with auto-detection on decode), and FOD placeholders
        // stay restricted to plain files via `path_is_transformed`.
        let _ = wps365_sdk::TransformPolicyV2::parse_rules_json(
            config.options.get("transform_rules").map(String::as_str),
        )?;
        let explicit_remote=explicit_delete_mode(config,"delete_remote_mode","delete_remote")?;
        let explicit_local=explicit_delete_mode(config,"delete_local_mode","delete_local")?;
        if explicit_remote.is_some()||explicit_local.is_some(){
            // A newly versioned choice may not silently enable the other
            // direction through an absent legacy default.
            ensure!((explicit_remote.is_some()||config.options.contains_key("delete_remote"))&&
                (explicit_local.is_some()||config.options.contains_key("delete_local")),
                "WPS deletion policy is unsupported by this version; both directions must be specified");
        }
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
            delete_remote: if explicit_remote==Some(ExplicitDeleteMode::Off){false}else{boolean("delete_remote",true)?},
            delete_local: if explicit_local==Some(ExplicitDeleteMode::Off){false}else{boolean("delete_local",true)?},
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
    #[serde(default)]
    stored_codec: Option<String>,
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
    /// With a key in use, a file row without a codec, or with `auto`, was written
    /// before codecs were recorded: nobody knows how that file is stored.
    fn may_be_encrypted(&self) -> bool {
        match self.stored_codec.as_deref() {
            None | Some("auto") => self.kind == "file",
            Some(codec) => codec.contains("crypt"),
        }
    }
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
            stored_codec: None,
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
            stored_codec: None,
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
    /// A folder that this pass has just created.
    fn created(path: &str, base: &Baseline) -> Self {
        Self {
            path: path.to_owned(),
            group_id: base.group_id,
            id: base.remote_id,
            parent_id: base.parent_id,
            kind: "dir".into(),
            remote_name: base.remote_name.clone(),
            size: 0,
            mtime: base.remote_mtime,
            fver: base.fver,
            fsha: String::new(),
            is_root: false,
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

#[derive(Default)]
struct ActionEffects {
    representation_pending: bool,
    created_feedback_id: Option<String>,
    retained_remote_directory: bool,
    retained_local_directory: bool,
}

#[derive(Default)]
struct PassReport {
    missing_items: retained::Targets,
    local_retained_dirs: BTreeMap<String, cloudsync_base::sync_decision::LocalRetainedInfo>,
    conflicts: conflict_review::Batch,
    blocking_paths: BTreeSet<String>,
    retry_paths: BTreeSet<String>,
    scan_deferred_paths: BTreeSet<String>,
    resolved_conflicts: usize,
    filtered_directories: BTreeSet<String>,
    ask_missing: bool,
    refresh_after_repair: bool,
    // Don't certify an ancestor as fully synchronized while a child is held.
    unsettled_ancestors: BTreeSet<String>,
}

impl PassReport {
    fn retain_missing(&mut self, path: &str, target: retained::Target) {
        self.missing_items.insert(path.to_owned(), target);
        self.protect_ancestors(path);
    }

    /// Nothing at or below this path may be changed by this pass.
    fn hold(&mut self, path: &str) {
        self.scan_deferred_paths.insert(path.to_owned());
        self.retry_paths.insert(path.to_owned());
        self.protect_ancestors(path);
    }

    fn protect_ancestors(&mut self, path: &str) {
        let mut child = path;
        while let Some((parent, _)) = child.rsplit_once('/') {
            if !self.unsettled_ancestors.insert(parent.to_owned()) {
                break;
            }
            child = parent;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
    fn namespace_removal(&self)->bool{
        matches!(self,Self::DeleteRemoteDir{..}|Self::DeleteLocalDir{..}|Self::DeleteRemoteFile{..}
            |Self::DeleteLocalFile{..}|Self::DeleteLocalPlaceholder{..})
    }
}

// A verified removal no longer owns the old pathname. Do not clear/write
// its volatile status: the item is absent, or that name might already belong
// to a new object. The existing advisory view refresh remains independent.
fn verified_action_feedback_with(path:&Path,refresh_only:bool,feedback:Option<cloudsync_base::platform::FileFeedback>,
    publish:impl FnOnce(&Path,cloudsync_base::platform::FileFeedback),refresh:impl FnOnce(&Path)){
    if let Some(state)=feedback{
        if !refresh_only{publish(path,state);}
        refresh(path);
    }
}

#[cfg(test)]
#[test]
fn verified_removal_refreshes_without_writing_unowned_path_status(){
    use std::cell::RefCell;
    let path=Path::new("synthetic-only");
    let p=||"synthetic-only".to_owned();
    let removes=[Action::DeleteRemoteDir{path:p()},Action::DeleteLocalDir{path:p()},
        Action::DeleteRemoteFile{path:p()},Action::DeleteLocalFile{path:p()},Action::DeleteLocalPlaceholder{path:p()}];
    let others=[Action::Conflict{path:p()},Action::CreateRemoteDir{path:p()},Action::CreateLocalDir{path:p()},
        Action::UploadNew{path:p()},Action::UpdateFile{path:p()},Action::DownloadFile{path:p()},
        Action::CreatePlaceholder{path:p()},Action::UpdatePlaceholder{path:p()}];
    for (action,removed) in removes.into_iter().map(|a|(a,true)).chain(others.into_iter().map(|a|(a,false))){
        assert_eq!(action.namespace_removal(),removed);
        for(success,pending) in [(true,false),(true,true),(false,false),(false,true)]{
            let calls=RefCell::new(Vec::new());
            let feedback=cloudsync_base::platform::FileFeedback::after_verified_action(success,pending);
            verified_action_feedback_with(path,removed,feedback,
                |target,state|{assert_eq!(target,path);assert_eq!(Some(state),feedback);calls.borrow_mut().push("status");},
                |target|{assert_eq!(target,path);calls.borrow_mut().push("refresh");});
            let expected=if !success{vec![]}else if removed{vec!["refresh"]}else{vec!["status","refresh"]};
            assert_eq!(*calls.borrow(),expected);
        }
    }
}

// Dedicated seed-only mapping is narrower than ordinary WPS display-name
// sanitization. Never adopt a lossy or truncated alias as the local component.
fn seed_only_local_component(provider_name:&str,folder_id:i64)->Result<String>{
    let mapped=safe_segment(provider_name,folder_id);
    let stem=provider_name.split('.').next().unwrap_or("");
    let superscript_device=matches!(stem.to_ascii_uppercase().as_str(),
        "COM\u{b9}"|"COM\u{b2}"|"COM\u{b3}"|"LPT\u{b9}"|"LPT\u{b2}"|"LPT\u{b3}");
    ensure!(!provider_name.is_empty()&&!provider_name.starts_with('.')&&provider_name.len()<=170&&
        !provider_name.contains(['/', '\\', ':', '\0'])&&
        !superscript_device&&!stem.ends_with(' ')&&model::valid_path(provider_name)&&
        !provider_name.eq_ignore_ascii_case(model::WORK)&&mapped==provider_name,
        "saved-seed selected-folder local component is not exact and ordinary");
    Ok(mapped)
}
fn seed_only_require_same_root(expected:&Root,observed:&Root)->Result<()>{
    ensure!(expected.group_id==observed.group_id&&expected.folder_id==observed.folder_id&&expected.display==observed.display,
        "saved-seed selected root changed");
    Ok(())
}
#[cfg(test)]
#[test]
fn saved_seed_only_selected_root_receipt_rejects_rename_and_identity_change(){
    let expected=Root{display:"Folder".into(),group_id:11,folder_id:22};
    assert!(seed_only_require_same_root(&expected,&Root{display:"Folder".into(),group_id:11,folder_id:22}).is_ok());
    assert!(seed_only_require_same_root(&expected,&Root{display:"folder".into(),group_id:11,folder_id:22}).is_err());
    assert!(seed_only_require_same_root(&expected,&Root{display:"Other".into(),group_id:11,folder_id:22}).is_err());
    assert!(seed_only_require_same_root(&expected,&Root{display:"Folder".into(),group_id:12,folder_id:22}).is_err());
    assert!(seed_only_require_same_root(&expected,&Root{display:"Folder".into(),group_id:11,folder_id:23}).is_err());
}
fn seed_only_component_wire(component:&str)->Result<String>{
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD,Engine as _};
    let checked=seed_only_local_component(component,1)?;
    let encoded=URL_SAFE_NO_PAD.encode(checked.as_bytes());
    ensure!(!encoded.is_empty()&&encoded.len()<=227,"saved-seed local component receipt exceeds bound");
    Ok(encoded)
}
/// One explicit ordinary synthetic file; remote identity is absent only for
/// the initial upload. Caller must establish ownership of the test folder.
#[derive(Clone,Debug)]
pub struct SeedOnlyScope{name:String,remote:Option<(i64,i64)>,expected_scope_digest:Option<String>,approved_authorities:Vec<String>,allow_provider_signed_storage:bool}
impl SeedOnlyScope{
    pub fn new(name:String,id:Option<i64>,version:Option<i64>,expected_scope_digest:Option<String>,authorities:Vec<String>)->Result<Self>{
        Self::new_with_storage_policy(name,id,version,expected_scope_digest,authorities,false)
    }
    pub fn new_with_storage_policy(name:String,id:Option<i64>,version:Option<i64>,expected_scope_digest:Option<String>,authorities:Vec<String>,allow_provider_signed_storage:bool)->Result<Self>{
        ensure!(!allow_provider_signed_storage||authorities.is_empty(),"saved-seed provider signed storage cannot mix fixed authorities");
        ensure!(!name.is_empty()&&name.len()<=128&&name.as_bytes()[0].is_ascii_alphanumeric()&&
            name.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-'))&&model::valid_path(&name)&&safe_segment(&name,1)==name,
            "invalid saved-seed test filename");
        let remote=match(id,version){(None,None)=>None,(Some(id),Some(version)) if id>0&&version>0=>Some((id,version)),_=>bail!("invalid saved-seed remote identity")};
        ensure!(expected_scope_digest.as_ref().is_none_or(|d|cloudsync_base::ordinary_file::valid_digest(d)),
            "invalid saved-seed scope digest");
        Ok(Self{name,remote,expected_scope_digest,approved_authorities:WpsClient::checked_seed_only_storage_authorities(&authorities)?,allow_provider_signed_storage})
    }
    fn digest(&self,binding:&str,component:&str)->Result<String>{
        ensure!(cloudsync_base::ordinary_file::valid_digest(binding),"saved-seed authenticated binding unavailable");
        let component=seed_only_local_component(component,1)?;
        // Old explicit fixed authorities keep the V3 local mapping digest.
        // A provider-returned signed address policy is not a wildcard list and
        // has a distinct domain, requiring a fresh matching metadata receipt.
        if self.allow_provider_signed_storage{
            Ok(model::digest(&serde_json::to_vec(&("CloudSync/WPS-seed-only-scope/v4-provider-signed",binding,&component,&self.name,self.remote,&self.approved_authorities,true))?))
        }else{
            Ok(model::digest(&serde_json::to_vec(&("CloudSync/WPS-seed-only-scope/v3",binding,&component,&self.name,self.remote,&self.approved_authorities))?))
        }
    }
    fn selection(options:&Options)->Result<(i64,i64)>{
        let selected=super::parse_folders(&options.folders)?;
        // This opt-in test has an exact one-target contract; the public legacy
        // parser may still deduplicate and ignore empty comma components.
        ensure!(!options.folders.contains(','),"saved-seed test requires one explicit raw folder selection");
        ensure!(!options.cloud_files&&!options.delete_local&&!options.delete_remote&&options.scope=="folders"&&
            selected.len()==1&&selected[0].0>0&&selected[0].1>0,
            "saved-seed test requires one selected ordinary WPS folder with both deletion flags off");
        Ok(selected[0])
    }
    fn check_remote(&self,group:i64,parent:i64,files:&[WpsFile])->Result<()>{
        match(self.remote,files){
            (None,[])=>Ok(()),
            (Some((id,version)),[file]) if file.id==id&&file.fver==version&&file.groupid==group&&file.parentid==parent&&
                file.ftype=="file"&&!file.deleted&&file.fname==self.name&&file.fsize>=0=>Ok(()),
            _=>bail!("saved-seed test folder contents do not match the authorized synthetic item"),
        }
    }
    fn observe(&self,client:&WpsClient,group:i64,parent:i64)->Result<(Root,Vec<WpsFile>)>{
        let (folder,files)=client.seed_only_test_folder(group,parent)
            .map_err(|_|anyhow::anyhow!("saved-seed selected-folder metadata unavailable"))?;
        self.check_remote(group,parent,&files)?;
        let display=seed_only_local_component(&folder.name,parent)?;
        Ok((Root{display,group_id:group,folder_id:parent},files))
    }
}
#[cfg(test)]
#[test]
fn saved_seed_only_provider_signed_scope_has_distinct_receipt_and_rejects_mixed_policy()->Result<()>{
    let name="synthetic.bin".to_owned();let binding="a".repeat(64);
    let fixed=SeedOnlyScope::new(name.clone(),None,None,None,vec![])?;
    let explicit_fixed=SeedOnlyScope::new_with_storage_policy(name.clone(),None,None,None,vec![],false)?;
    let dynamic=SeedOnlyScope::new_with_storage_policy(name.clone(),None,None,None,vec![],true)?;
    assert_eq!(fixed.digest(&binding,"Folder")?,explicit_fixed.digest(&binding,"Folder")?);
    assert_ne!(fixed.digest(&binding,"Folder")?,dynamic.digest(&binding,"Folder")?);
    assert_ne!(dynamic.digest(&binding,"Folder")?,dynamic.digest(&binding,"folder")?);
    assert!(SeedOnlyScope::new_with_storage_policy(name.clone(),None,None,None,vec!["fixture.invalid".into()],true).is_err());
    let known=SeedOnlyScope::new_with_storage_policy(name,Some(7),Some(2),None,vec![],true)?;
    assert!(known.allow_provider_signed_storage);assert_ne!(known.digest(&binding,"Folder")?,dynamic.digest(&binding,"Folder")?);
    Ok(())
}
#[cfg(test)]
#[test]
fn saved_seed_only_scope_refuses_unknown_or_wrong_identity_without_mutation(){
    let name="cs-synthetic.bin".to_owned();
    let empty=SeedOnlyScope::new(name.clone(),None,None,None,vec![]).unwrap();
    let known=SeedOnlyScope::new(name.clone(),Some(10),Some(2),None,vec![]).unwrap();
    let binding="a".repeat(64);
    assert_ne!(empty.digest(&binding,"Fixture").unwrap(),known.digest(&binding,"Fixture").unwrap());
    assert_ne!(known.digest(&binding,"Fixture").unwrap(),known.digest(&"b".repeat(64),"Fixture").unwrap());
    let mut approved=known.clone();approved.approved_authorities=vec!["fixture.invalid".into()];
    assert_ne!(known.digest(&binding,"Fixture").unwrap(),approved.digest(&binding,"Fixture").unwrap());
    assert_ne!(known.digest(&binding,"Fixture").unwrap(),known.digest(&binding,"fixture").unwrap());
    assert_ne!(known.digest(&binding,"Fixture").unwrap(),known.digest(&binding,"Other").unwrap());
    let f=WpsFile{id:10,groupid:7,parentid:8,fname:name,ftype:"file".into(),fver:2,fsize:3,..WpsFile::default()};
    assert!(empty.check_remote(7,8,&[]).is_ok());
    assert!(empty.check_remote(7,8,&[f.clone()]).is_err());
    assert!(known.check_remote(7,8,&[f.clone()]).is_ok());
    assert!(known.check_remote(7,8,&[]).is_err());
    let mut wrong=f.clone();wrong.fver+=1;assert!(known.check_remote(7,8,&[wrong]).is_err());
    let mut wrong=f.clone();wrong.fname="unknown".into();assert!(known.check_remote(7,8,&[wrong]).is_err());
    let mut wrong=f.clone();wrong.parentid+=1;assert!(known.check_remote(7,8,&[wrong]).is_err());
    assert!(known.check_remote(7,8,&[f.clone(),f]).is_err());
}

#[cfg(test)]
#[test]
fn saved_seed_only_admission_requires_single_raw_nonroot_ordinary_target(){
    let config=|scope:&str,folders:&str,local:&str,remote:&str,cloud:&str|Config{
        processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend:"wps".into(),credentials:BTreeMap::new(),
        options:BTreeMap::from([("scope".into(),scope.into()),("folders".into(),folders.into()),
            ("delete_local".into(),local.into()),("delete_remote".into(),remote.into()),("cloud_files".into(),cloud.into())]),
    };
    let test=|scope,folders,local,remote,cloud|Options::from_config(&config(scope,folders,local,remote,cloud)).and_then(|o|SeedOnlyScope::selection(&o));
    assert_eq!(test("folders","7:8","false","false","false").unwrap(),(7,8));
    for folders in ["7:0","7:8,7:8","7:8,7:9","7:8,","7:8,,",",7:8",""]{
        assert!(test("folders",folders,"false","false","false").is_err(),"{folders}");
    }
    assert!(test("drive","7:8","false","false","false").is_err());
    assert!(test("folders","7:8","true","false","false").is_err());
    assert!(test("folders","7:8","false","true","false").is_err());
    assert!(test("folders","7:8","false","false","true").is_err());
    assert_eq!(super::parse_folders("7:8,7:8,").unwrap(),vec![(7,8)],"legacy parser unchanged");
}

#[cfg(test)]
#[test]
fn saved_seed_only_local_component_rejects_lossy_or_case_alias_and_bounds_wire(){
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD,Engine as _};
    for valid in ["CloudSync-test","中文测试", "test 2", "x.y"]{
        let component=seed_only_local_component(valid,17).unwrap();
        assert_eq!(component,valid);
        let wire=seed_only_component_wire(&component).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&wire).unwrap(),valid.as_bytes());
        assert!(wire.len()<=227);
    }
    for invalid in ["",".","..",".hidden",".hidden.txt","../x","a/b","a\\b","a:b","name.","name "," name","CON","CON .txt","COM\u{b9}","com\u{b2}.txt","COM\u{b3}","LPT\u{b9}.txt","lpt\u{b2}","LPT\u{b3}.bin","<x>","a\0b",model::WORK]{
        assert!(seed_only_local_component(invalid,17).is_err());
    }
    assert!(seed_only_local_component(&"a".repeat(171),17).is_err());
    assert!(seed_only_local_component("a/b",17).is_err()); // no adoption of a_b alias
    assert!(seed_only_local_component("a_b",17).is_ok());
    assert_ne!(seed_only_component_wire("Folder").unwrap(),seed_only_component_wire("folder").unwrap());
}
#[cfg(test)]
fn seed_only_persist_download(file:tempfile::NamedTempFile,dest:&Path)->Result<()>{
    ensure!(fs::symlink_metadata(dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "saved-seed download destination is not absent");
    file.persist_noclobber(dest).map_err(|_|anyhow::anyhow!("saved-seed download no-clobber publication refused"))?;
    Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn saved_seed_only_original_handle_refuses_replace_or_writer()->Result<()>{
    use std::io::Write;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;let path=t.path().join("source.bin");
    let mut initial=fs::File::create(&path)?;initial.write_all(b"synthetic held source")?;initial.sync_all()?;drop(initial);
    let meta=fs::symlink_metadata(&path)?;
    let entry=Entry{kind:"file".into(),size:meta.len(),hash:blake3::hash(b"synthetic held source").to_hex().to_string(),file_key:model::file_key(&path,&meta),..Entry::default()};
    let (file,id)=seed_only_open_original(&path,&entry)?;
    assert!(!id.is_empty());assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    assert!(fs::remove_file(&path).is_err());assert!(fs::rename(&path,t.path().join("other.bin")).is_err());
    assert_eq!(seed_only_source_identity(&file)?.1,id);
    let mut wrong=entry.clone();wrong.file_key="invalid".into();assert!(seed_only_open_original(&path,&wrong).is_err());
    drop(file);assert_eq!(fs::read(&path)?.as_slice(),b"synthetic held source".as_slice());Ok(())
}
#[cfg(test)]
#[test]
fn saved_seed_only_download_noclobber_preserves_existing_file(){ use std::io::Write;
    let t=tempfile::tempdir().unwrap();let dest=t.path().join("fixture.bin");
    fs::write(&dest,b"existing synthetic").unwrap();
    let mut staged=tempfile::NamedTempFile::new_in(t.path()).unwrap();staged.write_all(b"new synthetic").unwrap();
    assert!(seed_only_persist_download(staged,&dest).is_err());assert_eq!(fs::read(&dest).unwrap(),b"existing synthetic");
    let mut staged=tempfile::NamedTempFile::new_in(t.path()).unwrap();staged.write_all(b"new synthetic").unwrap();
    let absent=t.path().join("absent.bin");seed_only_persist_download(staged,&absent).unwrap();
    assert_eq!(fs::read(&absent).unwrap(),b"new synthetic");
}
/// A placeholder/reparse destination must remain owned by the qualified
/// provider operation. Failure or unsupported conversion is not delete authority.
fn ordinary_download_destination_kind(is_file:bool,is_symlink:bool,is_reparse:bool,cloud:bool)->Result<()> {
    ensure!(is_file&&!is_symlink&&!is_reparse&&!cloud,
        "WPS ordinary download cannot replace nonordinary or placeholder destination; existing object retained");
    Ok(())
}
fn require_ordinary_download_destination(dest:&Path,expected:&Entry)->Result<()> {
    let m=fs::symlink_metadata(dest)?;
    #[cfg(windows)]
    let reparse={use std::os::windows::fs::MetadataExt;m.file_attributes()&0x400!=0};
    #[cfg(not(windows))]
    let reparse=false;
    ordinary_download_destination_kind(m.is_file(),m.file_type().is_symlink(),reparse,cloud::is_placeholder(dest))?;
    let key=model::file_key(dest,&m);
    ensure!(!expected.file_key.is_empty()&&key==expected.file_key,
        "WPS ordinary download destination identity changed; existing object retained");
    Ok(())
}

#[cfg(test)]
#[test]
fn ordinary_download_fallback_retains_nonordinary_and_identity_changed()->Result<()>{
    assert!(ordinary_download_destination_kind(true,false,false,false).is_ok());
    for state in [(true,false,true,true),(true,false,true,false),(true,false,false,true),(true,true,false,false),(false,false,false,false)]{
        assert!(ordinary_download_destination_kind(state.0,state.1,state.2,state.3).is_err());
    }
    let temp=tempfile::tempdir()?;
    let dest=temp.path().join("leaf.bin");
    fs::write(&dest,b"same synthetic bytes")?;
    let expected=Entry{kind:"file".into(),file_key:model::file_key(&dest,&fs::symlink_metadata(&dest)?),..Entry::default()};
    #[cfg(any(unix,windows))]
    require_ordinary_download_destination(&dest,&expected)?;
    fs::rename(&dest,temp.path().join("original.bin"))?;
    fs::write(&dest,b"same synthetic bytes")?;
    assert!(require_ordinary_download_destination(&dest,&expected).is_err());
    assert_eq!(fs::read(&dest)?,b"same synthetic bytes");
    Ok(())
}

/// Publish a planned absent ordinary destination without replacing a late arrival.
/// The caller must still establish its ordinary workspace/path invariants; this
/// is a no-clobber leaf publication, not an ancestor lease or an existing-file CAS.
// Identity is advisory for Explorer only; neither unavailable metadata nor
// an identity mismatch changes the existing no-clobber download result.
#[cfg(any(windows,test))]
fn matched_creation_stage(before:Option<(String,String)>,published:Option<(String,String)>)->Option<String>{
    let before=before?;
    if before.0.is_empty()||before.1.is_empty()||published.as_ref()!=Some(&before){return None;}
    Some(before.0)
}
fn verified_creation_baseline(stage:Option<String>,baseline_key:&str)->Option<String>{
    stage.filter(|id|!id.is_empty()&&id==baseline_key)
}
fn verified_creation_current(verified:Option<&str>,current:Option<&str>)->bool{
    verified.is_some_and(|id|!id.is_empty()&&current==Some(id))
}
fn unchanged_upload_feedback_key(prior:Option<&str>,committed:Option<&str>)->bool{
    prior.is_some_and(|id|!id.is_empty()&&committed==Some(id))
}
#[cfg(test)]
#[test]
fn unchanged_upload_feedback_requires_exact_nonempty_committed_key(){
    assert!(unchanged_upload_feedback_key(Some("original"),Some("original")));
    assert!(!unchanged_upload_feedback_key(Some("original"),Some("new")));
    assert!(!unchanged_upload_feedback_key(Some("original"),None));
    assert!(!unchanged_upload_feedback_key(None,Some("original")));
    assert!(!unchanged_upload_feedback_key(Some(""),Some("")));
}
fn persist_absent_ordinary_download(file:tempfile::NamedTempFile,dest:&Path,path:&str)->Result<Option<String>>{
    #[cfg(windows)]
    let before=seed_only_source_identity(file.as_file()).ok();
    let published=file.persist_noclobber(dest).map_err(|e|anyhow!("replace local file {path}: {}",e.error))?;
    // NamedTempFile returns its file handle. Observe the actual staged file
    // identity before and through publication, never an unrelated same-byte
    // arrival observed later by a pathname readback. Drop as before.
    #[cfg(windows)]
    {Ok(matched_creation_stage(before,seed_only_source_identity(&published).ok()))}
    #[cfg(not(windows))]
    {drop(published);Ok(None)}
}

#[test]
fn absent_download_display_witness_requires_same_stage_full_id_and_baseline(){
    let key=|legacy:&str,full:&str|Some((legacy.to_owned(),full.to_owned()));
    assert_eq!(matched_creation_stage(key("a","full-a"),key("a","full-a")),Some("a".into()));
    assert!(matched_creation_stage(key("a","full-a"),key("b","full-b")).is_none());
    assert!(matched_creation_stage(key("a","full-a"),key("a","full-b")).is_none());
    assert!(matched_creation_stage(None,key("a","full-a")).is_none());
    assert!(matched_creation_stage(key("a","full-a"),None).is_none());
    assert!(matched_creation_stage(key("","full-a"),key("","full-a")).is_none());
    assert_eq!(verified_creation_baseline(Some("a".into()),"a"),Some("a".into()));
    assert!(verified_creation_baseline(Some("a".into()),"same-byte-newcomer").is_none());
    assert!(verified_creation_baseline(None,"a").is_none());
    assert!(verified_creation_current(Some("a"),Some("a")));
    assert!(!verified_creation_current(Some("a"),Some("replacement")));
    assert!(!verified_creation_current(None,Some("a")));
    assert!(!verified_creation_current(Some("a"),None));
    assert!(!verified_creation_current(Some(""),Some("")));
}

#[cfg(test)]
#[test]
fn ordinary_absent_download_never_clobbers_late_arrival()->Result<()>{
    use std::io::Write;
    let t=tempfile::tempdir()?;
    let dest=t.path().join("late.bin");
    let mut staged=tempfile::NamedTempFile::new_in(t.path())?;
    staged.write_all(b"remote synthetic")?;
    assert!(!dest.exists());
    // A local file arrives after the planner's final absent observation.
    fs::write(&dest,b"local late synthetic")?;
    let prior=model::file_key(&dest,&fs::symlink_metadata(&dest)?);
    #[cfg(any(unix,windows))]
    assert!(!prior.is_empty(),"owned fixture identity unavailable");
    assert!(persist_absent_ordinary_download(staged,&dest,"late.bin").is_err());
    assert_eq!(fs::read(&dest)?,b"local late synthetic");
    assert_eq!(model::file_key(&dest,&fs::symlink_metadata(&dest)?),prior);

    let absent=t.path().join("absent.bin");
    let mut staged=tempfile::NamedTempFile::new_in(t.path())?;
    staged.write_all(b"remote synthetic")?;
    let witness=persist_absent_ordinary_download(staged,&absent,"absent.bin")?;
    assert_eq!(fs::read(&absent)?,b"remote synthetic");
    #[cfg(windows)]
    {
        let actual_key=model::file_key(&absent,&fs::symlink_metadata(&absent)?);
        assert_eq!(witness.as_deref(),Some(actual_key.as_str()));
        assert!(!actual_key.is_empty());
    }
    #[cfg(not(windows))]
    assert!(witness.is_none());
    Ok(())
}

// WPS allocates the conflict name in the original item's directory. Windows
// MoveFileExW with zero flags must not replace an existing destination or copy
// across volumes. This protects the target leaf only, not the source identity
// or ancestor path from concurrent changes; no automatic rollback on failure.
#[cfg(windows)]
fn move_wps_conflict_copy(from:&Path,to:&Path)->std::io::Result<()>{
    use std::os::windows::ffi::OsStrExt;
    if !from.is_absolute()||!to.is_absolute()||from.parent().is_none()||from.parent()!=to.parent()||from==to{
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"invalid WPS conflict copy paths"));
    }
    let wide=|p:&Path|->std::io::Result<Vec<u16>>{
        let mut out=p.as_os_str().encode_wide().collect::<Vec<_>>();
        if out.contains(&0){return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"invalid WPS conflict copy path"));}
        out.push(0);Ok(out)
    };
    let f=wide(from)?;let t=wide(to)?;
    if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(f.as_ptr(),t.as_ptr(),0)}==0{
        Err(std::io::Error::last_os_error())
    }else{Ok(())}
}
// The provider path may span sibling directories. Unlike the ordinary held
// path it is still a pathname operation, but never requests replacement.
#[cfg(windows)]
fn move_remote_placeholder_noclobber(from:&Path,to:&Path)->Result<()>{
    use std::os::windows::ffi::OsStrExt;
    ensure!(from.is_absolute()&&to.is_absolute()&&from!=to,"invalid WPS placeholder move");
    let encode=|p:&Path|->Result<Vec<u16>>{
        let mut v=p.as_os_str().encode_wide().collect::<Vec<_>>();
        ensure!(!v.contains(&0),"invalid WPS placeholder move path");
        v.push(0);Ok(v)
    };
    let from=encode(from)?;let to=encode(to)?;
    if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(from.as_ptr(),to.as_ptr(),0)}==0{
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
// Retain existing non-Windows rename semantics in this Windows-focused repair.
#[cfg(not(windows))]
fn move_wps_conflict_copy(from:&Path,to:&Path)->std::io::Result<()>{fs::rename(from,to)}

fn persist_wps_canonical_conflict(file:tempfile::NamedTempFile,dest:&Path,path:&str)->Result<Option<String>>{
    persist_absent_ordinary_download(file,dest,path).context("install canonical conflict file")
}

#[cfg(all(test,windows))]
#[test]
fn ordinary_conflict_publication_preserves_both_late_arrivals()->Result<()>{
    use std::io::Write;
    let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;
    let original=root.join("original.bin");let target=root.join("conflict.bin");
    fs::write(&original,b"local conflict original")?;
    let old=model::file_key(&original,&fs::symlink_metadata(&original)?);
    assert!(!old.is_empty());
    assert!(!target.exists());
    // Target appeared after unique conflict name allocation.
    fs::write(&target,b"independent late target")?;
    let late_target=model::file_key(&target,&fs::symlink_metadata(&target)?);
    assert!(!late_target.is_empty());
    assert!(move_wps_conflict_copy(&original,&target).is_err());
    assert_eq!(fs::read(&original)?,b"local conflict original");
    assert_eq!(fs::read(&target)?,b"independent late target");
    assert_eq!(model::file_key(&original,&fs::symlink_metadata(&original)?),old);
    assert_eq!(model::file_key(&target,&fs::symlink_metadata(&target)?),late_target);
    let copy=root.join("conflict-second.bin");
    move_wps_conflict_copy(&original,&copy)?;
    assert!(!original.exists());assert_eq!(model::file_key(&copy,&fs::symlink_metadata(&copy)?),old);
    let mut staged=tempfile::NamedTempFile::new_in(&root)?;staged.write_all(b"remote conflict replacement")?;
    // A third independent local version appears after a successful preservation move.
    fs::write(&original,b"independent late original")?;
    let late_original=model::file_key(&original,&fs::symlink_metadata(&original)?);
    assert!(!late_original.is_empty());
    assert!(persist_wps_canonical_conflict(staged,&original,"original.bin").is_err());
    assert_eq!(fs::read(&original)?,b"independent late original");
    assert_eq!(fs::read(&copy)?,b"local conflict original");
    assert_eq!(fs::read(&target)?,b"independent late target");
    assert_eq!(model::file_key(&original,&fs::symlink_metadata(&original)?),late_original);
    assert_eq!(model::file_key(&copy,&fs::symlink_metadata(&copy)?),old);
    assert_eq!(model::file_key(&target,&fs::symlink_metadata(&target)?),late_target);
    let fresh=root.join("canonical-fresh.bin");
    let mut staged=tempfile::NamedTempFile::new_in(&root)?;staged.write_all(b"remote conflict replacement")?;
    persist_wps_canonical_conflict(staged,&fresh,"canonical-fresh.bin")?;
    assert_eq!(fs::read(&fresh)?,b"remote conflict replacement");
    Ok(())
}


#[cfg(windows)]
fn seed_only_source_identity(file:&fs::File)->Result<(String,String)>{
    let _=cloudsync_base::managed_local_security::locked_id(file)?;
    held_windows_identity(file)
}
#[cfg(windows)]
fn held_windows_identity(file:&fs::File)->Result<(String,String)>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,GetFileInformationByHandleEx,BY_HANDLE_FILE_INFORMATION,FileIdInfo,FILE_ID_INFO};
    let mut old:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut old)}!=0&&old.dwVolumeSerialNumber!=0&&
        (old.dwFileAttributes&0x10!=0||old.nNumberOfLinks==1)&&
        (old.nFileIndexHigh!=0||old.nFileIndexLow!=0),"saved-seed source identity unavailable");
    let mut full:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut full as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0&&
        full.VolumeSerialNumber!=0&&full.FileId.Identifier!=[0;16],"saved-seed full source identity unavailable");
    let legacy=format!("{:x}:{:x}",old.dwVolumeSerialNumber,((old.nFileIndexHigh as u64)<<32)|old.nFileIndexLow as u64);
    let id=full.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>();
    Ok((legacy,format!("{:016x}:{id}",full.VolumeSerialNumber)))
}
#[cfg(windows)]
fn rename_ordinary_local_held(w:&Workspace,old:&str,new:&str,expected:&Entry,qualified:impl FnOnce()->Result<()>)->Result<()> {
    use std::io::Read;
    let from=w.path(old)?;let to=w.path(new)?;
    ensure!(from!=to,"WPS local rename requires distinct paths");
    let mut leases=Vec::new();
    for path in [&from,&to]{
        let parent=path.parent().context("WPS rename parent unavailable")?;
        cloudsync_base::managed_local_security::local_ntfs(parent)?;
        let ancestors=parent.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
        ensure!(!ancestors.is_empty()&&ancestors.len()<=64,"WPS local rename ancestor bound");
        for ancestor in ancestors.into_iter().rev(){leases.push(cloudsync_base::model::ordinary_directory_lease(ancestor)?);}
    }
    ensure!(w.path(old)?==from&&w.path(new)?==to,"WPS local rename path changed");
    let held=cloudsync_base::managed_local_security::open_move_io(&from,false)?;
    let mut source=held.reader();
    let (legacy,physical)=seed_only_source_identity(&held)?;
    ensure!(expected.kind=="file"&&!expected.file_key.is_empty()&&legacy==expected.file_key&&held.metadata()?.len()==expected.size,
        "WPS local rename source identity changed");
    let mut hasher=blake3::Hasher::new();let mut buffer=[0u8;65536];let mut count=0u64;
    loop{
        let n=source.read(&mut buffer)?;if n==0{break}
        count=count.checked_add(n as u64).context("WPS local rename byte overflow")?;
        ensure!(count<=expected.size,"WPS local rename source length changed");
        hasher.update(&buffer[..n]);
    }
    ensure!(count==expected.size&&hasher.finalize().to_hex().as_str()==expected.hash,"WPS local rename source content changed");
    ensure!(seed_only_source_identity(&held)?==(legacy,physical),"WPS local rename source identity changed");
    seed_only_held_path_matches(&held,&from)?;
    w.verify()?;qualified()?;
    // No replace is enforced by the kernel, not by an earlier absent check.
    cloudsync_base::managed_local_security::rename_locked(&held,&to)?;
    seed_only_held_path_matches(&held,&to)?;
    Ok(())
}

#[cfg(all(windows,test))]
#[test]
fn remote_ordinary_rename_never_clobbers_late_target_or_same_byte_source_replacement(){
    let temp=tempfile::tempdir().unwrap();
    let root=temp.path().join("root");let state=temp.path().join("state");
    fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
    let w=Workspace::open(&root,&state).unwrap();
    fs::create_dir(w.root.join("folder")).unwrap();
    let from=w.root.join("old.bin");let to=w.root.join("folder/new.bin");
    fs::write(&from,b"source witness").unwrap();
    let entry=w.inspect("old.bin",None,true).unwrap();
    fs::write(&to,b"late unrelated target").unwrap();
    assert!(rename_ordinary_local_held(&w,"old.bin","folder/new.bin",&entry,||Ok(())).is_err());
    assert_eq!(fs::read(&from).unwrap(),b"source witness");
    assert_eq!(fs::read(&to).unwrap(),b"late unrelated target");
    fs::remove_file(&to).unwrap();
    fs::rename(&from,w.root.join("parked.bin")).unwrap();
    fs::write(&from,b"source witness").unwrap();
    assert!(rename_ordinary_local_held(&w,"old.bin","folder/new.bin",&entry,||Ok(())).is_err());
    assert!(!to.exists()&&from.is_file());
    let current=w.inspect("old.bin",None,true).unwrap();
    assert!(rename_ordinary_local_held(&w,"old.bin","folder/new.bin",&current,||bail!("fixture revoked")).is_err());
    assert!(!to.exists()&&from.is_file());
    rename_ordinary_local_held(&w,"old.bin","folder/new.bin",&current,||Ok(())).unwrap();
    assert!(!from.exists());assert_eq!(fs::read(&to).unwrap(),b"source witness");
    assert_eq!(model::file_key(&to,&fs::symlink_metadata(&to).unwrap()),current.file_key);
}

#[cfg(windows)]
fn remove_ordinary_local_held(w:&Workspace,name:&str,expected:&Entry,qualified:impl FnOnce()->Result<()>)->Result<()> {
    use std::io::Read;
    let target=w.path(name)?;
    let parent=target.parent().context("WPS local deletion parent unavailable")?;
    cloudsync_base::managed_local_security::local_ntfs(parent)?;
    let ancestors=parent.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
    ensure!(!ancestors.is_empty()&&ancestors.len()<=64,"WPS local deletion ancestor bound");
    let mut leases=Vec::with_capacity(ancestors.len());
    for ancestor in ancestors.into_iter().rev(){leases.push(cloudsync_base::model::ordinary_directory_lease(ancestor)?);}
    ensure!(w.path(name)?==target,"WPS local deletion path changed");
    let held=cloudsync_base::managed_local_security::open_move_io(&target,false)?;
    let mut source=held.reader();
    let (legacy,physical)=seed_only_source_identity(&held)?;
    ensure!(expected.kind=="file"&&!expected.file_key.is_empty()&&legacy==expected.file_key&&held.metadata()?.len()==expected.size,
        "WPS local deletion identity changed; file retained");
    let mut hasher=blake3::Hasher::new();
    let mut data=[0u8;65536];
    let mut count=0u64;
    loop {
        let n=source.read(&mut data)?;
        if n==0{break;}
        count=count.checked_add(n as u64).context("WPS local deletion byte overflow")?;
        ensure!(count<=expected.size,"WPS local deletion length changed");
        hasher.update(&data[..n]);
    }
    // Reader owns another Arc to the exclusive IOCP handle. The pathname
    // disappears on the last close, so finish reading before disposition.
    // Keep the owner locked through the identity and authority checks.
    drop(source);
    ensure!(count==expected.size&&hasher.finalize().to_hex().as_str()==expected.hash,
        "WPS local deletion content changed; file retained");
    ensure!(seed_only_source_identity(&held)?==(legacy,physical)&&held.metadata()?.len()==expected.size,"WPS local deletion held identity changed");
    seed_only_held_path_matches(&held,&target)?;
    w.verify()?;
    qualified()?;
    cloudsync_base::managed_local_security::delete_locked(&held)?;
    drop(held);
    match fs::symlink_metadata(&target){
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Ok(_)=>bail!("WPS local deletion pathname remains occupied; baseline retained"),
        Err(error)=>Err(error.into()),
    }
}

#[cfg(all(windows,test))]
#[test]
fn ordinary_local_disposition_refuses_replacement_and_hardlink() {
    let temp=tempfile::tempdir().unwrap();
    let root=temp.path().join("root");let state=temp.path().join("state");
    fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
    let w=Workspace::open(&root,&state).unwrap();
    let target=w.root.join("leaf.bin");
    fs::write(&target,b"fixture bytes").unwrap();
    let prior=w.inspect("leaf.bin",None,true).unwrap();
    let parked=w.root.join("original.bin");
    fs::rename(&target,&parked).unwrap();
    fs::write(&target,b"fixture bytes").unwrap();
    assert!(remove_ordinary_local_held(&w,"leaf.bin",&prior,||Ok(())).is_err());
    assert_eq!(fs::read(&target).unwrap(),b"fixture bytes");
    let current=w.inspect("leaf.bin",None,true).unwrap();
    let alias=w.root.join("alias.bin");
    fs::hard_link(&target,&alias).unwrap();
    assert!(remove_ordinary_local_held(&w,"leaf.bin",&current,||Ok(())).is_err());
    assert!(target.is_file()&&alias.is_file());
    fs::remove_file(alias).unwrap();
    assert!(remove_ordinary_local_held(&w,"leaf.bin",&current,||bail!("fixture authority revoked")).is_err());
    assert!(target.is_file());
    remove_ordinary_local_held(&w,"leaf.bin",&current,||Ok(())).unwrap();
    assert!(!target.exists()&&parked.is_file());
}

#[cfg(windows)]
fn seed_only_open_original(path:&Path,entry:&Entry)->Result<(fs::File,String)>{
    use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
    let before=fs::symlink_metadata(path)?;
    ensure!(before.is_file()&&before.file_attributes()&0x400==0&&entry.kind=="file"&&!entry.file_key.is_empty(),"saved-seed original not ordinary");
    let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let (legacy,physical)=seed_only_source_identity(&file)?;
    let meta=fs::symlink_metadata(path)?;
    ensure!(meta.is_file()&&meta.file_attributes()&0x400==0&&legacy==entry.file_key&&model::file_key(path,&meta)==legacy&&file.metadata()?.len()==entry.size,
        "saved-seed original identity changed before staging");
    Ok((file,physical))
}
#[cfg(windows)]
fn seed_only_held_path_matches(file:&fs::File,path:&Path)->Result<()>{
    let parent=path.parent().context("saved-seed held parent unavailable")?;
    cloudsync_base::managed_local_security::ordinary(parent,true)?;
    let expected=parent.canonicalize()?.join(path.file_name().context("saved-seed held leaf unavailable")?);
    ensure!(expected==path,"saved-seed held namespace not canonical");
    held_final_path_matches(file,path)
}
#[cfg(windows)]
fn held_final_path_matches(file:&fs::File,path:&Path)->Result<()>{
    use std::os::windows::{ffi::OsStrExt,io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let expected:Vec<u16>=path.as_os_str().encode_wide().collect();
    let mut actual=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle() as _,actual.as_mut_ptr(),actual.len() as u32,0)} as usize;
    ensure!(n>0&&n<actual.len()&&actual[..n]==expected,"saved-seed held namespace changed");Ok(())
}
#[cfg(windows)]
fn seed_only_verify_parent(file:&fs::File,path:&Path,private:bool)->Result<()>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0&&
        info.dwFileAttributes&0x410==0x10&&info.dwVolumeSerialNumber!=0&&
        (info.nFileIndexHigh!=0||info.nFileIndexLow!=0),"saved-seed ordinary directory handle unavailable");
    let id=format!("{:08x}:{:08x}{:08x}",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow);
    cloudsync_base::managed_local_security::local_ntfs(path)?;
    ensure!(cloudsync_base::managed_local_security::identity(path,true)?==id,"saved-seed held directory identity changed");
    seed_only_held_path_matches(file,path)?;
    if private{cloudsync_base::managed_local_security::private_dir(path)?;}
    Ok(())
}
#[cfg(windows)]
fn seed_only_hold_archive_parent(path:&Path)->Result<fs::File>{
    cloudsync_base::managed_local_security::private_dir(path)?;
    let file=cloudsync_base::model::ordinary_directory_lease(path)?;
    seed_only_verify_parent(&file,path,true)?;Ok(file)
}
struct SeedOnlyHeldOriginal{
    stable:Arc<cloudsync_base::upload_source::StableUploadSource>,
    _parent:fs::File,
    path:PathBuf,
    entry:Entry,
}
impl SeedOnlyHeldOriginal{
    #[cfg(windows)]
    fn verify_identity(&self,path:&Path,expected_hash:&str,expected_size:u64)->Result<()>{
        ensure!(path==self.path&&self.entry.hash==expected_hash&&self.entry.size==expected_size,"saved-seed original expected identity changed");
        let parent=path.parent().context("saved-seed original parent unavailable")?;
        seed_only_verify_parent(&self._parent,parent,false)?;
        let reader=self.stable.open_reader()?;
        seed_only_held_path_matches(&reader,path)?;
        self.stable.verify_unchanged()?;
        ensure!(self.stable.legacy_file_key()==self.entry.file_key&&self.stable.len()==expected_size,
            "saved-seed original physical identity changed");
        Ok(())
    }
    #[cfg(windows)]
    fn verify(&mut self,path:&Path,expected_hash:&str,expected_size:u64)->Result<()>{
        self.verify_identity(path,expected_hash,expected_size)?;
        let digest=cloudsync_transfer_io::source::ContentDigest::new(expected_size,blake3::Hash::from_hex(expected_hash)?);
        self.stable.verify_no_body_content(digest)?;
        self.verify_identity(path,expected_hash,expected_size)?;
        Ok(())
    }
    #[cfg(not(windows))]
    fn verify(&mut self,_:&Path,_:&str,_:u64)->Result<()>{bail!("saved-seed original handle unsupported")}
}
// Seed-only download publication retains the actual exclusively held new file,
// not a pathname re-open or an ordinary Workspace::inspect result.
#[cfg(windows)]
type ExclusiveStage=cloudsync_transfer_io::file::Exclusive;
#[cfg(not(windows))]
type ExclusiveStage=fs::File;
struct SeedOnlyHeldDownload{file:ExclusiveStage,_parent:fs::File,path:PathBuf,physical:String}
impl SeedOnlyHeldDownload{
    #[cfg(windows)]
    fn entry(&mut self,path:&Path,hash:&str,size:u64)->Result<Entry>{
        use std::io::{Seek,SeekFrom};
        ensure!(self.path==path,"saved-seed download path changed");
        let parent=path.parent().context("saved-seed download parent unavailable")?;
        seed_only_verify_parent(&self._parent,parent,false)?;
        seed_only_held_path_matches(&self.file,path)?;
        let (key,id)=seed_only_source_identity(&self.file)?;
        ensure!(id==self.physical,"saved-seed download physical identity changed");
        let before=self.file.metadata()?;
        let got=cloudsync_base::ordinary_file::copy_checked(&mut self.file.reader(),&mut std::io::sink(),size)?;
        let after=self.file.metadata()?;
        let (key_after,id_after)=seed_only_source_identity(&self.file)?;
        ensure!(got.size==size&&got.digest==hash&&before.len()==size&&after.len()==size&&
            before.modified()?==after.modified()?&&key==key_after&&id==id_after,
            "saved-seed held download changed");
        seed_only_held_path_matches(&self.file,path)?;
        seed_only_verify_parent(&self._parent,parent,false)?;
        let modified=after.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
        Ok(Entry{kind:"file".into(),hash:hash.into(),size,modified,file_key:key,..Entry::default()})
    }
    #[cfg(not(windows))]
    fn entry(&mut self,_:&Path,_:&str,_:u64)->Result<Entry>{bail!("saved-seed held download unsupported")}
}
#[cfg(windows)]
fn seed_only_publish_held_download(mut downloaded:tempfile::NamedTempFile,dest:&Path,parent:fs::File,hash:&str,size:u64)->Result<SeedOnlyHeldDownload>{
    use std::io::{Seek,SeekFrom};
    ensure!(fs::symlink_metadata(dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "saved-seed download destination not known absent");
    let dir=dest.parent().context("saved-seed download parent unavailable")?;
    seed_only_verify_parent(&parent,dir,false)?;
    let stage_path=dir.join(format!(".cloudsync-download-{}",cloudsync_base::model::new_id()));
    let stage=cloudsync_base::managed_local_security::open_move_io(&stage_path,true)?;
    let prepared=(||->Result<String>{
        let (_,id)=seed_only_source_identity(&stage)?;
        let got=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(downloaded.as_file())?,&mut stage.writer(),size)?;
        ensure!(got.size==size&&got.digest==hash,"saved-seed download stage content mismatch");
        stage.sync_all()?;
        let verified=cloudsync_base::ordinary_file::copy_checked(&mut stage.reader(),&mut std::io::sink(),size)?;
        ensure!(verified.size==size&&verified.digest==hash&&seed_only_source_identity(&stage)?.1==id,
            "saved-seed download stage verification failed");
        Ok(id)
    })();
    let physical=match prepared{
        Ok(id)=>id,
        Err(e)=>{if cloudsync_base::managed_local_security::delete_locked(&stage).is_err(){return Err(e.context("saved-seed owned unpublished stage retained"))}return Err(e)}
    };
    // Last check within the qualified local owner scope; absolute native
    // path calls are not an atomic defence against an arbitrary same-user actor.
    // Never remove by pathname or retry an uncertain rename. Native helper
    // sets ReplaceIfExists=0 and checks the resulting held-handle pathname.
    seed_only_verify_parent(&parent,dir,false)?;
    seed_only_held_path_matches(&stage,&stage_path)?;
    cloudsync_base::managed_local_security::rename_locked(&stage,dest)?;
    cloudsync_base::model::sync_dir(dir)?;
    let mut held=SeedOnlyHeldDownload{file:stage,_parent:parent,path:dest.to_owned(),physical};
    let _=held.entry(dest,hash,size)?;
    Ok(held)
}
#[cfg(all(test,windows))]
#[test]
fn saved_seed_only_download_held_publication_retains_no_clobber_identity()->Result<()>{
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let tmp=tempfile::tempdir()?;
    let dir=tmp.path().canonicalize()?;
    let lease=||->Result<fs::File>{Ok(fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(&dir)?)};
    let data=b"synthetic download exact";
    let hash=blake3::hash(data).to_hex().to_string();let size=data.len() as u64;
    let make=||->Result<tempfile::NamedTempFile>{let mut t=tempfile::NamedTempFile::new_in(&dir)?;t.write_all(data)?;t.as_file().sync_all()?;Ok(t)};
    let occupied=dir.join("occupied.bin");fs::write(&occupied,b"synthetic sentinel")?;
    assert!(seed_only_publish_held_download(make()?,&occupied,lease()?,&hash,size).is_err());
    assert_eq!(fs::read(&occupied)?,b"synthetic sentinel");
    let absent=dir.join("new.bin");
    assert!(seed_only_publish_held_download(make()?,&absent,lease()?,&"0".repeat(64),size).is_err());
    assert!(!absent.exists());
    let mut held=seed_only_publish_held_download(make()?,&absent,lease()?,&hash,size)?;
    let first=held.entry(&absent,&hash,size)?;
    assert!(!first.file_key.is_empty());
    assert!(fs::OpenOptions::new().write(true).open(&absent).is_err());
    assert!(fs::rename(&absent,dir.join("replacement.bin")).is_err());
    assert!(fs::remove_file(&absent).is_err());
    assert_eq!(held.entry(&absent,&hash,size)?.file_key,first.file_key);
    assert!(held.entry(&occupied,&hash,size).is_err());
    drop(held);assert_eq!(fs::read(&absent)?,data);
    assert_eq!(fs::read(&occupied)?,b"synthetic sentinel");Ok(())
}
#[cfg(test)]
struct SeedOnlyHeldArchive{file:ExclusiveStage,parent:fs::File,path:PathBuf,physical:String}
#[cfg(test)]
impl SeedOnlyHeldArchive{
    #[cfg(windows)]
    fn verify(&mut self,expected:&Path,hash:&str,size:u64)->Result<()>{
        ensure!(self.path==expected,"saved-seed archive path changed");
        let dir=expected.parent().context("saved-seed archive parent unavailable")?;
        seed_only_verify_parent(&self.parent,dir,true)?;
        seed_only_held_path_matches(&self.file,expected)?;
        cloudsync_base::managed_local_security::private_file_locked(&self.file)?;
        ensure!(seed_only_source_identity(&self.file)?.1==self.physical,"saved-seed archive physical identity changed");
        let got=cloudsync_base::ordinary_file::copy_checked(&mut self.file.reader(),&mut std::io::sink(),size)?;
        ensure!(got.digest==hash&&got.size==size&&seed_only_source_identity(&self.file)?.1==self.physical,
            "saved-seed held archive bytes changed");
        cloudsync_base::managed_local_security::private_file_locked(&self.file)?;
        seed_only_held_path_matches(&self.file,expected)?;
        seed_only_verify_parent(&self.parent,dir,true)?;Ok(())
    }
    #[cfg(not(windows))]
    fn verify(&mut self,_:&Path,_:&str,_:u64)->Result<()>{bail!("saved-seed held archive unsupported")}
}
#[cfg(all(test,windows))]
fn seed_only_publish_held_archive(input:&mut fs::File,expected:&Path,hash:&str,size:u64)->Result<SeedOnlyHeldArchive>{
    use std::io::Seek;
    let dir=expected.parent().context("saved-seed archive parent unavailable")?;
    let parent=seed_only_hold_archive_parent(dir)?;
    ensure!(fs::symlink_metadata(expected).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "saved-seed archive target not known absent");
    let stage_path=dir.join(format!(".cloudsync-archive-{}",cloudsync_base::model::new_id()));
    let file=cloudsync_base::managed_local_security::create_wps_archive_io(&stage_path)?;
    let prepared=(||->Result<String>{
        cloudsync_base::managed_local_security::private_file_locked(&file)?;
        let (_,id)=seed_only_source_identity(&file)?;
        // The IOCP reader owns its offset. Reset the caller's held stage
        // independently so it is ready even when digest verification fails.
        input.rewind()?;
        let got=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(input)?,&mut file.writer(),size)?;
        ensure!(got.digest==hash&&got.size==size,"saved-seed archive stage mismatch");
        file.sync_all()?;
        let readback=cloudsync_base::ordinary_file::copy_checked(&mut file.reader(),&mut std::io::sink(),size)?;
        ensure!(readback.digest==hash&&readback.size==size&&seed_only_source_identity(&file)?.1==id,"saved-seed archive readback mismatch");
        seed_only_verify_parent(&parent,dir,true)?;
        Ok(id)
    })();
    let physical=match prepared{Ok(id)=>id,Err(e)=>{
        if cloudsync_base::managed_local_security::delete_locked(&file).is_err(){return Err(e.context("saved-seed unpublished archive retained"))}
        return Err(e)
    }};
    // Existing no-replace native handle rename; on an uncertain outcome no
    // pathname cleanup or retry. Windows directory sync has no crash-durability guarantee.
    cloudsync_base::managed_local_security::rename_locked(&file,expected)?;
    cloudsync_base::model::sync_dir(dir)?;
    let mut held=SeedOnlyHeldArchive{file,parent,path:expected.to_owned(),physical};
    held.verify(expected,hash,size)?;Ok(held)
}
#[cfg(all(test,windows))]
#[test]
fn saved_seed_only_archive_holds_private_parent_and_final_identity()->Result<()>{
    use std::io::{Write,Seek,SeekFrom};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let tmp=tempfile::tempdir()?;let root=tmp.path().canonicalize()?;
    let dir=root.join("private-archive");cloudsync_base::managed_local_security::create_private(&dir)?;
    let other=root.join("other-archive");cloudsync_base::managed_local_security::create_private(&other)?;
    let data=b"synthetic archived source";let hash=blake3::hash(data).to_hex().to_string();let size=data.len() as u64;
    let mut input=tempfile::NamedTempFile::new_in(&root)?;input.write_all(data)?;input.as_file().sync_all()?;
    let dest=dir.join("owned.revision");
    let rejected=dir.join("rejected.revision");
    assert_eq!(input.as_file_mut().stream_position()?,size);
    let rejected_error=seed_only_publish_held_archive(input.as_file_mut(),&rejected,&"0".repeat(64),size)
        .err().context("incorrect archive digest unexpectedly accepted")?;
    assert_eq!(rejected_error.to_string(),"saved-seed archive stage mismatch");
    assert!(fs::symlink_metadata(&rejected).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
    assert!(fs::read_dir(&dir)?.next().is_none(),"qualified unpublished stage must be cleaned");
    assert_eq!(input.as_file_mut().stream_position()?,0);
    input.as_file_mut().seek(SeekFrom::Start(1))?;
    let mut held=seed_only_publish_held_archive(input.as_file_mut(),&dest,&hash,size)?;
    assert_eq!(input.as_file_mut().stream_position()?,0);
    held.verify(&dest,&hash,size)?;
    assert!(seed_only_verify_parent(&held.parent,&other,true).is_err());
    assert!(held.verify(&other.join("owned.revision"),&hash,size).is_err());
    assert!(fs::rename(&dir,root.join("moved")).is_err());
    assert!(fs::OpenOptions::new().write(true).open(&dest).is_err());
    assert!(fs::remove_file(&dest).is_err());
    assert!(seed_only_publish_held_archive(input.as_file_mut(),&dest,&hash,size).is_err());
    held.verify(&dest,&hash,size)?;
    let physical=seed_only_source_identity(&held.file)?.1;
    let acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&held.file)?;
    drop(held);
    let archive=cloudsync_base::managed_local_security::private_archive_locked(&dest)?;
    assert_eq!(seed_only_source_identity(&archive)?.1,physical);
    assert_eq!(cloudsync_base::managed_local_security::acl_fingerprint_handle(&archive)?,acl);
    drop(archive);
    assert_eq!(fs::read(&dest)?,data);
    assert_eq!(fs::read_dir(&dir)?.count(),1,"only the verified new archive may remain");
    input.as_file_mut().seek(SeekFrom::Start(0))?;let got=cloudsync_base::ordinary_file::copy_checked(input.as_file_mut(),&mut std::io::sink(),size)?;
    assert_eq!(got.digest,hash);Ok(())
}
// Closed diagnostic state for a dedicated one-shot; never format an error chain.
#[derive(Clone,Copy)]
enum SeedOnlyDiagnosticPhase{Open,Admission,OriginalStaging,#[allow(dead_code)] ArchivePublication,ArchiveInsert,UploadRequest,UploadRemoteConfirm,UploadLocalConfirm,UploadBaseline,DownloadRequest,DownloadPublication,DownloadBaseline,FinalVerify}
impl SeedOnlyDiagnosticPhase{fn key(self)->&'static str{match self{
 Self::Open=>"host-open",Self::Admission=>"admission",Self::OriginalStaging=>"original-staging",Self::ArchivePublication=>"archive-publication",
 Self::ArchiveInsert=>"archive-insert",Self::UploadRequest=>"upload-request",Self::UploadRemoteConfirm=>"upload-remote-confirm",
 Self::UploadLocalConfirm=>"upload-local-confirm",Self::UploadBaseline=>"upload-baseline",Self::DownloadRequest=>"download-request",
 Self::DownloadPublication=>"download-publication",Self::DownloadBaseline=>"download-baseline",Self::FinalVerify=>"final-verify"}}}
#[derive(Clone,Copy)]
enum SeedOnlyRevisionObservation{NotObserved,Unknown,Pending,Confirmed,ExistingConfirmed}
impl SeedOnlyRevisionObservation{fn key(self)->&'static str{match self{
 Self::NotObserved=>"not-observed",Self::Unknown=>"unknown",Self::Pending=>"pending",Self::Confirmed=>"confirmed",Self::ExistingConfirmed=>"existing-confirmed"}}}
fn seed_only_failure_json(error:&anyhow::Error,phase:SeedOnlyDiagnosticPhase,pending:SeedOnlyRevisionObservation)->serde_json::Value{
 let category=error.downcast_ref::<wps365_sdk::client::SeedOnlyStorageFault>().map(|v|v.key()).unwrap_or("host-stage-unverified");
 serde_json::json!({"category":category,"phase":phase.key(),"pending":pending.key(),"transfer_verified":false,"automatic_retry":false,"remote_mutation":"unknown"})
}
pub fn seed_only_open_failure_json(error:&anyhow::Error)->serde_json::Value{
 seed_only_failure_json(error,SeedOnlyDiagnosticPhase::Open,SeedOnlyRevisionObservation::NotObserved)
}
#[cfg(test)]
#[test]
fn seed_only_failure_diagnostic_is_fixed_and_preserves_uncertainty(){
 let error=anyhow::anyhow!("synthetic-private-value-must-not-escape");
 let v=seed_only_failure_json(&error,SeedOnlyDiagnosticPhase::ArchiveInsert,SeedOnlyRevisionObservation::Unknown);
 assert_eq!(v["category"],"host-stage-unverified");assert_eq!(v["phase"],"archive-insert");assert_eq!(v["pending"],"unknown");
 assert_eq!(v["transfer_verified"],false);assert_eq!(v["automatic_retry"],false);assert_eq!(v["remote_mutation"],"unknown");
 assert_eq!(v.as_object().unwrap().len(),6);assert!(!v.to_string().contains("synthetic-private-value"));
}
// Resolve old logical names only for a previously unseen path with a
// suffix-like leaf. Never reuse this projection as move/delete authority.
type PriorLeaves<'a> = std::cell::OnceCell<std::collections::HashMap<(i64, i64), Option<(&'a str, &'a str)>>>;

pub struct WpsSync {
    w: Workspace,
    processor_family:cloudsync_engine::processor_family_gate::VerifiedProcessorFamily,
    family_config:Config,
    // Only a real registered normal startup may host the ordinary policy
    // mailbox. Seed, explicit restore and standalone fixtures never do.
    #[cfg(windows)] owner_policy_storage:Option<PathBuf>,
    file_parallelism: usize,
    extension_rules: cloudsync_base::extension_rules::SuffixRules,
    reloader: cloudsync_base::storage_transforms::TransformReloader,
    badges: cloudsync_base::storage_transforms::ExplorerBadgeCache,
    badges_dirty: bool,
    empty_file_guard: cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
    active_reconcile_paths: BTreeSet<String>,
    active_reconcile_jobs: Vec<cloudsync_base::storage_transforms::ReconcileJob>,
    discovered_codecs: BTreeMap<String, String>,
    header_probes_left: usize,
    // Physical names include excluded children. Zero marks ambiguity or a
    // reservation for this pass. Never release a name after an uncertain write.
    wire_names: std::collections::HashMap<(i64, i64, String), i64>,
    announced_serial_parts: bool,
    db: Connection,
    client: Arc<WpsClient>,
    options: Options,
    explicit_local_recycle_requested:bool,
    track_original_recovery:bool,
    #[cfg(windows)]
    automatic_readbacks:BTreeSet<String>,
    #[cfg(windows)]
    startup_refresh:Option<BTreeSet<String>>,
    #[cfg(windows)]
    issue_tree:Option<cloud::IssueTree>,
    restore_returned_original:bool,
    #[cfg(windows)] original_restore_lease:Option<recycle_restore::OriginalRestoreLease>,
    #[cfg(windows)] original_tracking_lease:Option<recycle_restore::OriginalRestoreLease>,
    #[cfg(all(windows,debug_assertions,feature="owned-wps-recycle-fixture"))]
    local_recycle_capability:Option<crate::wps_local_recycle_host_adapter::QualifiedLocalRecycle>,
    roots: Vec<Root>,
    baseline: BTreeMap<String, Baseline>,
    pending_replaced_paths:std::cell::RefCell<BTreeSet<String>>,
    provider: Option<WpsCloud>,
    pin_errors_active: bool,
    pending_audit: cloud::PendingAuditScheduler,
    pause_hydration: cloudsync_engine::pause_hydration::Policy,
    #[cfg(windows)] seed_only_owner:Option<cloudsync_base::model::WpsSessionCacheOwner>,
    seed_only_scope:Option<SeedOnlyScope>,
    seed_only_pass_started:bool,
    seed_only_diag_phase:SeedOnlyDiagnosticPhase,
    seed_only_diag_revision:SeedOnlyRevisionObservation,
    seed_only_download_witness:Option<(u64,String)>,
    seed_only_download_held:Option<SeedOnlyHeldDownload>,
    seed_only_upload_original:Option<SeedOnlyHeldOriginal>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    namespace_fixture_fault:Option<NamespaceFixtureFault>,
}

impl cloudsync_base::storage_capability::DirectoryUploadLimit for WpsSync {}

#[cfg(feature="owned-wps-loopback-fixture")]
#[derive(Clone,Copy,PartialEq,Eq)]
enum NamespaceFixtureFault{Arm,Settle,RemoteLocalSettle,RemoteDeleteArm,RemoteDeleteSettle}

const LOCAL_RECYCLE_SHIELD_DDL:&str="CREATE TABLE wps_local_recycle_intent_v1(path TEXT PRIMARY KEY,scope TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_id INTEGER NOT NULL,remote_ver INTEGER NOT NULL,remote_name TEXT NOT NULL,base_data TEXT NOT NULL,local_key TEXT NOT NULL,full_key TEXT NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,nonce TEXT NOT NULL,phase TEXT NOT NULL,receipt_digest TEXT) WITHOUT ROWID";
fn valid_recycle_legacy_key(key:&str)->bool{
    key.split_once(':').is_some_and(|(a,b)|!a.is_empty()&&a.len()<=8&&!b.is_empty()&&b.len()<=16&&
        a.bytes().chain(b.bytes()).all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f')))
}
fn valid_recycle_full_key(key:&str)->bool{
    key.split_once(':').is_some_and(|(a,b)|a.len()==16&&b.len()==32&&
        a.bytes().chain(b.bytes()).all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f'))&&
        a.bytes().any(|v|v!=b'0')&&b.bytes().any(|v|v!=b'0'))
}
// Read-only exact journal shield. Never infer restore from a same-name/hash.
#[derive(Default)]
struct LocalRecycleShield{
    direct:BTreeSet<String>,ancestors:BTreeSet<String>,ids:BTreeSet<(i64,i64)>,
    parents:BTreeSet<(i64,i64)>,names:BTreeSet<(i64,i64,String)>,local_keys:BTreeSet<String>,
    budget:usize,
}
impl LocalRecycleShield{
    fn insert_path(set:&mut BTreeSet<String>,budget:&mut usize,path:&str)->Result<()>{
        ensure!(model::valid_path(path)&&path.len()<=8192&&path.split('/').count()<=128,"invalid WPS recycle shield path");
        if set.insert(path.to_owned()){
            *budget=budget.checked_add(path.len()).context("WPS recycle shield budget overflow")?;
            ensure!(set.len()<=100_000&&*budget<=32*1024*1024,"WPS recycle shield budget exceeded");
        }
        Ok(())
    }
    fn mark_parent(&mut self,path:&str)->Result<()>{
        let mut p=path;
        loop{
            Self::insert_path(&mut self.ancestors,&mut self.budget,p)?;
            let Some((parent,_))=p.rsplit_once('/')else{break};p=parent;
        }
        Ok(())
    }
    fn add_path(&mut self,path:&str)->Result<()>{
        Self::insert_path(&mut self.direct,&mut self.budget,path)?;
        if let Some((parent,_))=path.rsplit_once('/'){self.mark_parent(parent)?;}
        Ok(())
    }
    fn load(db:&Connection)->Result<Self>{
        let mut result=Self::default();
        // The reader is also needed when this build cannot initiate a restore.
        // A partial or ambiguous journal must never look like an empty shield.
        let unsafe_schema:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='trigger'
                AND lower(tbl_name) IN ('wps_local_restore_verified_v1','wps_local_recycle_intent_v1','wps_base','wps_meta'))
             OR EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(tbl_name) IN
                ('wps_local_restore_verified_v1','wps_local_recycle_intent_v1','wps_base','wps_meta'))",
            [],|row|row.get(0))?;
        ensure!(!unsafe_schema,"WPS recycle journal shadow or trigger");
        let history=recycle_restore::check_history(db)?;
        let schema:Option<(String,String)>=db.query_row("SELECT type,sql FROM main.sqlite_master WHERE name='wps_local_recycle_intent_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((kind,sql))=schema else{ensure!(!history,"orphan WPS restore history");recycle_restore::check_attempt(db,false)?;return Ok(result)};
        ensure!(kind=="table"&&sql==LOCAL_RECYCLE_SHIELD_DDL,"WPS recycle journal exact schema differs; refusing reconciliation");
        let scope:String=db.query_row("SELECT value FROM main.wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        ensure!(cloudsync_base::ordinary_file::valid_digest(&scope),"WPS recycle journal binding unavailable");
        let mut query=db.prepare("SELECT
            CASE WHEN length(CAST(path AS BLOB))<=8192 THEN path END,
            CASE WHEN length(CAST(scope AS BLOB))=64 THEN scope END,
            group_id,parent_id,remote_id,remote_ver,
            CASE WHEN length(CAST(remote_name AS BLOB))<=8192 THEN remote_name END,
            CASE WHEN length(CAST(local_key AS BLOB))<=256 THEN local_key END,
            CASE WHEN length(CAST(phase AS BLOB))<=32 THEN phase END,
            CASE WHEN length(CAST(base_data AS BLOB))<=1048576 THEN base_data END,
            CASE WHEN length(CAST(full_key AS BLOB))=49 THEN full_key END,
            CASE WHEN length(CAST(hash AS BLOB))=64 THEN hash END,size,
            CASE WHEN length(CAST(nonce AS BLOB))=32 THEN nonce END,
            CASE WHEN receipt_digest IS NULL THEN NULL WHEN length(CAST(receipt_digest AS BLOB))=64 THEN receipt_digest ELSE '' END
            FROM main.wps_local_recycle_intent_v1 LIMIT 100001")?;
        let mut full_keys=BTreeSet::new();
        let mut nonces=BTreeSet::new();
        let mut rows=query.query([])?;let mut count=0usize;
        while let Some(row)=rows.next()?{
            count+=1;ensure!(count<=100000,"WPS recycle journal row budget exceeded");
            let path:String=row.get(0)?;let bound:String=row.get(1)?;let group:i64=row.get(2)?;
            let parent:i64=row.get(3)?;let id:i64=row.get(4)?;let ver:i64=row.get(5)?;
            let name:String=row.get(6)?;let key:String=row.get(7)?;let phase:String=row.get(8)?;
            let base_data:String=row.get(9)?;let full_key:String=row.get(10)?;let hash:String=row.get(11)?;
            let size:u64=row.get(12)?;let nonce:String=row.get(13)?;let receipt:Option<String>=row.get(14)?;
            ensure!(bound==scope&&group>0&&parent>=0&&id>0&&ver>0&&!name.is_empty()&&name.len()<=8192&&
                valid_recycle_legacy_key(&key)&&valid_recycle_full_key(&full_key)&&cloudsync_base::ordinary_file::valid_digest(&hash)&&
                size<=i64::MAX as u64&&nonce.len()==32&&nonce.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f'))&&
                matches!(phase.as_str(),"armed-unknown"|"no-request"|"observed-current-only"|"fully-deleted-incident")&&
                match phase.as_str(){"observed-current-only"=>receipt.as_deref().is_some_and(cloudsync_base::ordinary_file::valid_digest),_=>receipt.is_none()},
                "WPS recycle journal scope, identity, phase or receipt unqualified");
            let prior:Baseline=serde_json::from_str(&base_data).context("WPS recycle exact prior baseline invalid")?;
            ensure!(prior.kind=="file"&&prior.group_id==group&&prior.parent_id==parent&&prior.remote_id==id&&
                prior.fver==ver&&prior.remote_name==name&&prior.local_file_key==key&&prior.hash==hash&&prior.size==size,
                "WPS recycle exact prior baseline differs from intent");
            result.add_path(&path)?;
            result.budget=result.budget.checked_add(name.len()).and_then(|n|n.checked_add(key.len())).context("recycle shield identity budget overflow")?;
            ensure!(result.budget<=32*1024*1024,"recycle shield identity budget exceeded");
            ensure!(result.ids.insert((group,id))&&result.names.insert((group,parent,name))&&
                result.local_keys.insert(key)&&full_keys.insert(full_key)&&nonces.insert(nonce),
                "ambiguous WPS recycle journal identity");
            if parent>0{result.parents.insert((group,parent));}
        }
        recycle_restore::check_attempt(db,true)?;
        Ok(result)
    }
    fn active(&self)->bool{!self.direct.is_empty()}
    fn path_direct(&self,path:&str)->bool{
        if self.direct.contains(path){return true}
        let mut p=path;
        while let Some((parent,_))=p.rsplit_once('/'){
            if self.direct.contains(parent){return true}
            p=parent;
        }
        false
    }
    fn target(&self,path:&str,group:i64,parent:i64,name:&str,id:i64)->bool{
        self.path_direct(path)||(group>0&&id>0&&self.ids.contains(&(group,id)))||
            (group>0&&parent>=0&&self.names.contains(&(group,parent,name.to_owned())))
    }
    fn project_baseline(&mut self,baseline:&BTreeMap<String,Baseline>)->Result<()>{
        for (path,base) in baseline{
            if self.target(path,base.group_id,base.parent_id,&base.remote_name,base.remote_id)||
                (!base.local_file_key.is_empty()&&self.local_keys.contains(&base.local_file_key)){self.add_path(path)?;}
            if base.kind=="dir"&&self.parents.contains(&(base.group_id,base.remote_id)){self.mark_parent(path)?;}
        }
        Ok(())
    }
    fn project_current(&mut self,local:&BTreeMap<String,Entry>,remote:&BTreeMap<String,RemoteNode>)->Result<()>{
        for (path,entry) in local{
            if !entry.file_key.is_empty()&&self.local_keys.contains(&entry.file_key){self.add_path(path)?;}
        }
        for (path,node) in remote{
            if self.target(path,node.group_id,node.parent_id,&node.remote_name,node.id){self.add_path(path)?;}
            if node.kind=="dir"&&self.parents.contains(&(node.group_id,node.id)){self.mark_parent(path)?;}
        }
        Ok(())
    }
    fn seal_topology(&mut self,baseline:&BTreeMap<String,Baseline>,local:&BTreeMap<String,Entry>,remote:&BTreeMap<String,RemoteNode>,roots:&[Root])->Result<()>{
        let paths:Vec<String>=self.ancestors.iter().cloned().collect();
        for path in paths{
            let base=baseline.get(&path);let node=remote.get(&path);
            let stable_parent=matches!((base,node),(Some(b),Some(n)) if b.kind=="dir"&&n.kind=="dir"&&
                b.group_id>0&&b.remote_id>0&&b.group_id==n.group_id&&b.remote_id==n.id&&b.parent_id==n.parent_id&&
                b.remote_name==n.remote_name&&local.get(&path).is_some_and(|e|e.kind=="dir"));
            // Virtual roots intentionally omitted from local scan; actual
            // selected root ID + current virtual node must agree.
            let stable_root=roots.iter().any(|root|root.display==path&&node.is_some_and(|n|n.is_root&&n.kind=="dir"&&
                n.group_id==root.group_id&&n.id==root.folder_id));
            if !stable_parent&&!stable_root{self.add_path(&path)?;}
        }
        Ok(())
    }
    fn retain_baseline(&self,path:&str)->bool{self.path_direct(path)||self.ancestors.contains(path)}
}
fn ordinary_recycle_startup_allowed(active:bool, requested_cloud:bool, owned_cloud_root:bool)->bool{
    !active||(!requested_cloud&&!owned_cloud_root)
}

fn scope_binding(info: &wps365_sdk::client::LoginInfo, options: &Options, roots: &[Root]) -> Result<String> {
    scope_binding_ids(info.userid,info.companyid,&options.scope,roots)
}
fn scope_binding_ids(userid:i64,companyid:i64,scope:&str,roots:&[Root])->Result<String>{
    let selections: Vec<(i64,i64)> = roots.iter().map(|r| (r.group_id,r.folder_id)).collect();
    Ok(model::digest(&serde_json::to_vec(&serde_json::json!({
        "userid": userid, "companyid": companyid, "scope": scope,
        "roots": selections,
    }))?))
}
#[cfg(windows)]
fn qualify_checksum_scope(userid:i64,companyid:i64,scope:&str,roots:&[Root],persisted:&str)->Result<String>{
    ensure!(userid>0&&companyid>=0&&matches!(scope,"folders"|"drive")&&!roots.is_empty(),"WPS positive selected scope unavailable");
    let mut seen=BTreeSet::new();
    ensure!(roots.iter().all(|r|r.group_id>0&&r.folder_id>=0&&seen.insert((r.group_id,r.folder_id))),
        "WPS selected native roots invalid or ambiguous");
    let actual=scope_binding_ids(userid,companyid,scope,roots)?;
    ensure!(model::valid_hash(persisted)&&actual==persisted,"WPS authenticated selected scope changed");
    Ok(actual)
}
#[cfg(all(test,windows))]
#[test]
fn checksum_preference_scope_refuses_foreign_account_or_stale_roots()->Result<()>{
    let roots=[Root{display:"selected".into(),group_id:7,folder_id:11}];
    let prior=scope_binding_ids(5,9,"folders",&roots)?;
    assert_eq!(qualify_checksum_scope(5,9,"folders",&roots,&prior)?,prior);
    assert!(qualify_checksum_scope(6,9,"folders",&roots,&prior).is_err());
    assert!(qualify_checksum_scope(5,8,"folders",&roots,&prior).is_err());
    assert!(qualify_checksum_scope(5,9,"drive",&roots,&prior).is_err());
    let changed=[Root{display:"selected".into(),group_id:7,folder_id:12}];
    assert!(qualify_checksum_scope(5,9,"folders",&changed,&prior).is_err());
    let duplicate=[Root{display:"a".into(),group_id:7,folder_id:11},Root{display:"b".into(),group_id:7,folder_id:11}];
    let raw=scope_binding_ids(5,9,"folders",&duplicate)?;
    assert!(qualify_checksum_scope(5,9,"folders",&duplicate,&raw).is_err());
    assert!(qualify_checksum_scope(5,9,"folders",&roots,"").is_err());
    Ok(())
}

#[derive(Serialize,Deserialize)]
struct LocalRootBinding { identity:String, path:String }

// Return whether the row needs writing. Like desktop registration, follow a
// directory rename by identity; the path is only for diagnostics.
fn check_local_root(db:&Connection,root:&Path,identity:&str)->Result<bool>{
    ensure!(!identity.is_empty(),"cannot determine WPS local root identity");
    let raw:Option<String>=db.query_row("SELECT value FROM wps_meta WHERE key='local_root_v1'",[],|r|r.get(0)).optional()?;
    if let Some(raw)=raw{
        let saved:LocalRootBinding=serde_json::from_str(&raw).context("decode WPS local root binding")?;
        if saved.identity!=identity{
            return Err(super::startup::local_root_mismatch(format!("WPS local root identity changed; original path: {}",saved.path)))
        }
        return Ok(saved.path!=root.to_string_lossy())
    }
    // Legacy index: one tracked, same-kind item under this root is enough.
    // Do not create selected directories, walk the tree or read file bytes.
    let mut query=db.prepare("SELECT path,data FROM wps_base")?;
    let mut rows=query.query([])?;
    let mut empty=true;
    while let Some(row)=rows.next()?{
        empty=false;
        let relative:String=row.get(0)?;
        ensure!(model::valid_path(&relative),"invalid WPS baseline path");
        let mut item=root.to_owned();item.extend(relative.split('/'));
        let m=match fs::symlink_metadata(&item){
            Ok(m)=>m,
            Err(e) if matches!(e.kind(),std::io::ErrorKind::NotFound|std::io::ErrorKind::NotADirectory)=>continue,
            Err(e)=>return Err(e.into()),
        };
        let base:Baseline=serde_json::from_str(&row.get::<_,String>(1)?)?;
        if ((m.is_file()&&base.kind=="file")||(m.is_dir()&&base.kind=="dir"))&&item.canonicalize()?==item{return Ok(true)}
    }
    if !empty{return Err(super::startup::local_root_mismatch("WPS legacy local root identity cannot be established; no tracked items remain".into()))}
    Ok(true)
}

// Workspace::open creates the work directory and lock. If they are missing,
// refuse a replacement before even those writes. This unlocked read never
// authorizes sync: repeat the check under both locks in the binding transaction.
fn preflight_local_root(root:&Path,state:&Path)->Result<()>{
    if root.join(model::WORK).join("instance.lock").try_exists()?||!state.join("wps-sync.db").try_exists()?{return Ok(())}
    let root=root.canonicalize()?;
    let (state,_)=model::prepare_state_directory(&root,state,false)?;
    let db=Connection::open_with_flags(state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    // A crash during first schema creation can leave an uninitialized DB.
    let ready:bool=db.query_row("SELECT COUNT(*)=2 FROM main.sqlite_master WHERE type='table' AND name IN ('wps_meta','wps_base')",[],|r|r.get(0))?;
    if ready{check_local_root(&db,&root,&model::file_key(&root,&fs::metadata(&root)?))?;}
    Ok(())
}

// Future read-only fresh per-path admission; not ordinary Workspace open,
// not a mutation/activation permit. Explicit opt-in and exact positive
// singleton folder only; old Options contract remains closed for this key
// and for any active transform_rules.
#[derive(Debug)]
struct FreshCodecRequest {
    group: i64, folder: i64, raw_selection: String,
    rules: Vec<wps365_sdk::TransformPathRuleV2>,
}
impl FreshCodecRequest {
    fn from_config(config:&Config)->Result<Self>{
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        let option=|key:&str|config.options.get(key).map(String::as_str);
        ensure!(config.backend=="wps"&&option("wps_fresh_path_policy_readonly_v1")==Some("true")
            &&option("scope")==Some("folders")&&option("delete_remote")==Some("false")
            &&option("delete_local")==Some("false")&&option("cloud_files")==Some("false")
            &&!config.options.contains_key("delete_remote_mode")&&!config.options.contains_key("delete_local_mode"),
            "WPS fresh codec proof requires explicit ordinary singleton scope and both deletion directions off");
        let raw=option("folders").context("fresh WPS folder selection missing")?;
        let (g,f)=raw.split_once(':').context("fresh WPS folder selection not exact")?;
        let decimal=|v:&str|->Result<i64>{
            let n=v.parse::<i64>().context("fresh WPS identity not decimal")?;
            ensure!(n>0&&n.to_string()==v,"fresh WPS identity must be canonical positive decimal");Ok(n)
        };
        let group=decimal(g)?;let folder=decimal(f)?;
        let rules=wps365_sdk::TransformPolicyV2::parse_rules_json(option("transform_rules"))?;
        ensure!(!rules.is_empty(),"fresh WPS explicit path rules required");
        Ok(Self{group,folder,raw_selection:raw.into(),rules})
    }
}

#[cfg(windows)]
#[allow(dead_code)]
pub(crate) fn observe_fresh_path_policy_admission(config:&Config,state:&Path)
    ->Result<(super::path_policy_provenance::FreshScopeProjection,super::path_policy_provenance::FreshEmptyAdmission)>
{
    // Explicit new-state path only; never open/migrate/adopt a prior index.
    use cloudsync_base::managed_local_security as security;
    let request=FreshCodecRequest::from_config(config)?;
    let parent=state.parent().context("fresh WPS state parent absent")?;
    ensure!(state.is_absolute()&&parent.canonicalize()?==parent&&state.file_name().is_some(),
        "fresh WPS index path must be explicit canonical");
    security::ordinary(parent,true)?;security::local_ntfs(parent)?;security::private_dir(parent)?;
    let held=model::ordinary_directory_lease(parent)?;
    let identity=model::ordinary_handle_identity(&held,true)?;
    let require_absent=||->Result<()>{
        match fs::symlink_metadata(state){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
            Err(e)=>Err(e.into()),
            Ok(_)=>bail!("existing WPS index/state cannot be activated by fresh admission"),
        }
    };
    require_absent()?;
    // Resolve codec policy separately from the distinct saved-session-only
    // readonly transport. No WpsClient login/renew/cache/override path.
    // No actual caller/CLI activation in this source proposal.
    let policy=wps365_sdk::TransformPolicyV2::from_sources(
        |key|config.options.get(key).cloned(),|key|config.credentials.get(key).cloned())?;
    ensure!(policy.rules()==request.rules.as_slice()&&policy.fingerprint().is_some(),
        "fresh WPS rules need exact canonical resolved policy");
    let owner=wps365_sdk::client::FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(config,
        |reference|std::env::var(reference).map_err(|_|anyhow!("managed fresh WPS saved session unavailable")))?;
    let evidence=owner.observe(request.group,request.folder)?;
    ensure!(evidence.numeric_scope()==(request.group,request.folder),"fresh WPS SDK scope changed");
    let (before,page,after)=evidence.exact_observations();
    let name=before.get("fname").and_then(serde_json::Value::as_str).context("fresh WPS folder name absent")?;
    let mut roots=vec![Root{display:safe_segment(name,request.folder),group_id:request.group,folder_id:request.folder}];
    prepare_active_root_displays(&mut roots)?;
    ensure!(roots[0].display==name,"fresh WPS initial proof requires unaliased canonical display");
    // Use old binding implementation unchanged with the exact selection.
    let options=Options{scope:"folders".into(),folders:request.raw_selection,delete_remote:false,delete_local:false,
        check_seconds:default_interval(),cloud_files:false,conflict_policy:default_conflict_policy(),
        thumbnail_policy:default_thumbnail_policy()};
    let digest=scope_binding(evidence.login(),&options,&roots)?;
    let scope=super::path_policy_provenance::FreshScopeProjection::from_observed_root(
        &digest,request.group,request.folder,&roots[0].display)?;
    let admission=super::path_policy_provenance::FreshEmptyAdmission::qualify(
        &scope,&policy,before,request.group,request.folder,0,page,after)?;
    // Still no created state or remote content modification; historical
    // census cannot establish atomic provider create/no-replace semantics.
    require_absent()?;
    security::private_dir(parent)?;
    ensure!(parent.canonicalize()?==parent&&model::ordinary_handle_identity(&held,true)?==identity
        &&model::ordinary_handle_identity(&model::ordinary_directory_lease(parent)?,true)?==identity,
        "fresh WPS state parent changed during observation");
    Ok((scope,admission))
}

/// Safe local stdout contract for the explicit fresh WPS read-only command.
/// Never include raw account/cookie/config, provider error text, path-policy
/// fingerprint, original response body or credentials.
#[cfg(windows)]
#[derive(Serialize)]
pub struct FreshWpsPathPolicyInspectionV1 {
    schema:u8,status:&'static str,group_id:String,folder_id:String,
    exact_account_reobserved:bool,exact_projected_root:bool,terminal_empty_observed:bool,
    private_config_unchanged:bool,fresh_state_absent:bool,
    atomic_provider_absence:bool,ordinary_sync_enabled:bool,provider_mutation_authorized:bool,
    provider_mutations:bool,credential_cache_written:bool,
}

/// Explicit hidden CLI owner only. The exact private config is held
/// deny-write/delete across the read-only proof; any failure is sanitized
/// before crossing the CLI boundary. There is no workspace/registry/index
/// initialization and no alternate login or account endpoint.
/// Read-only ordinary local WPS replacement journal inspection. No account,
/// configuration, network, automatic recovery or writable profile opening.
#[cfg(windows)]
pub fn inspect_local_replace_pending(root:&Path,state:&Path,inspect:bool,max_bytes:u64)->Result<serde_json::Value>{
    local_replace::inspect_pending(root,state,inspect,max_bytes)
}
/// Explicit exact reviewed already-published local replacement settlement.
/// No provider, filesystem moves, delete, overwrite or automatic replay.
#[cfg(windows)]
pub fn settle_local_replace_pending(root:&Path,state:&Path,execute:bool,max_bytes:u64,operation:&str,epoch:u64,
    pending:&str,observation:&str,proposed:&str)->Result<serde_json::Value>{
    local_replace::settle_published(root,state,execute,max_bytes,operation,epoch,pending,observation,proposed)
}
#[cfg(windows)]
pub fn inspect_fresh_wps_path_policy(storage:&Path,state:&Path,inspect:bool)->Result<FreshWpsPathPolicyInspectionV1>{
    ensure!(inspect,"explicit fresh WPS read-only inspect required");
    let operation=||->Result<FreshWpsPathPolicyInspectionV1>{
        use std::io::{Seek,SeekFrom};
        ensure!(storage.is_absolute()&&state.is_absolute(),"fresh WPS inspect paths must be explicit");
        let config_path=recovery_ordinary_canonical(storage,false)?;
        let mut held=recovery_read_held(&config_path)?;
        let config_id=recovery_full_id(&held)?;
        let config_bytes=recovery_config_digest(&held)?;
        let config:Config=serde_json::from_reader(cloudsync_transfer_io::file::input(&held)?)?;
        let request=FreshCodecRequest::from_config(&config)?;
        let state_parent=recovery_ordinary_canonical(state.parent().context("fresh WPS state parent absent")?,true)?;
        let leaf=state.file_name().and_then(|v|v.to_str()).context("fresh WPS state leaf unavailable")?;
        ensure!(model::valid_path(leaf)&&!leaf.contains('/'),"fresh WPS state leaf not an exact ordinary name");
        let canonical_state=state_parent.join(leaf);
        // This returns historical verified observation only; deliberately
        // discard the temporary admission value, never create the index.
        let _observation=observe_fresh_path_policy_admission(&config,&canonical_state)?;
        seed_only_held_path_matches(&held,&config_path)?;
        ensure!(recovery_full_id(&held)?==config_id&&recovery_config_digest(&held)?==config_bytes,
            "fresh WPS private config changed");
        ensure!(fs::symlink_metadata(&canonical_state).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
            "fresh WPS state no longer absent");
        Ok(FreshWpsPathPolicyInspectionV1{schema:1,status:"observed_empty_readonly",
            group_id:request.group.to_string(),folder_id:request.folder.to_string(),
            exact_account_reobserved:true,exact_projected_root:true,terminal_empty_observed:true,
            private_config_unchanged:true,fresh_state_absent:true,atomic_provider_absence:false,
            ordinary_sync_enabled:false,provider_mutation_authorized:false,provider_mutations:false,
            credential_cache_written:false})
    };
    // Do not include provider-controlled messages or any config parse/auth
    // error chain in ordinary terminal output.
    operation().map_err(|_|anyhow!("WPS fresh path-policy read-only inspection held; no activation or provider mutation authorized"))
}

#[cfg(test)]
#[test]
fn fresh_wps_codec_opt_in_is_distinct_and_old_route_holds()->Result<()>{
    let mut config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::new(),credentials:BTreeMap::new()};
    assert!(FreshCodecRequest::from_config(&config).is_err());
    #[cfg(windows)]
    assert!(inspect_fresh_wps_path_policy(Path::new("not-opened"),Path::new("not-created"),false).is_err());
    config.options.extend([
        ("scope".into(),"folders".into()),("folders".into(),"7:6".into()),
        ("delete_remote".into(),"false".into()),("delete_local".into(),"false".into()),
        ("cloud_files".into(),"false".into()),("wps_fresh_path_policy_readonly_v1".into(),"true".into()),
        ("transform_rules".into(),r#"[{"kind":"file","path":"root/a.bin","patch":{"compress":"gzip"}}]"#.into()),
    ]);
    let request=FreshCodecRequest::from_config(&config)?;
    assert_eq!((request.group,request.folder),(7,6));
    assert!(Options::from_config(&config).is_err());
    config.options.insert("folders".into(),"7:6,7:7".into());
    assert!(FreshCodecRequest::from_config(&config).is_err());
    config.options.insert("folders".into(),"07:6".into());
    assert!(FreshCodecRequest::from_config(&config).is_err());
    config.options.insert("folders".into(),"7:6".into());
    config.options.insert("delete_remote".into(),"true".into());
    assert!(FreshCodecRequest::from_config(&config).is_err());
    config.options.remove("transform_rules");
    assert!(Options::from_config(&config).is_err());
    Ok(())
}

// Separate dedicated read-only pending reconciliation. No Workspace open,
// state-schema writes, upload ticket, commit, adoption, or provider deletion.
pub struct SeedOnlyPendingRecovery<'a>{
 pub root:&'a Path,pub state:&'a Path,pub snapshot:&'a Path,pub snapshot_sha256:&'a str,
 pub name:&'a str,pub bytes:u64,pub sha256:&'a str,pub sha1:&'a str,pub blake3:&'a str,
 pub readback:Option<(i64,i64,&'a str,&'a Path)>,
}
#[cfg(windows)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct RecoveryBytes{size:u64,blake3:String,sha1:String}
#[cfg(windows)]
fn recovery_bytes(file:&fs::File,limit:u64)->Result<RecoveryBytes>{
 recovery_input(file,cloudsync_transfer_io::file::Reader::new(file,0)?,limit,None)
}
#[cfg(windows)]
fn recovery_exclusive(file:&ExclusiveStage,limit:u64)->Result<RecoveryBytes>{
 recovery_input(file,file.reader(),limit,None)
}
// A previously established protocol receipt does not require rehashing
// SHA1 on every logical BLAKE3/size recheck of the same actual held stream.
#[cfg(windows)]
fn recovery_logical_input(file:&fs::File,source:impl std::io::Read,limit:u64)->Result<(u64,String)>{
    let mut h=blake3::Hasher::new();
    let size=recovery_chunks(file,source,limit,|bytes|{h.update(bytes);})?;
    Ok((size,h.finalize().to_hex().to_string()))
}
#[cfg(windows)]
fn recovery_logical_bytes(file:&fs::File,limit:u64)->Result<(u64,String)>{
    recovery_logical_input(file,cloudsync_transfer_io::file::Reader::new(file,0)?,limit)
}
#[cfg(windows)]
fn recovery_logical_exclusive(file:&ExclusiveStage,limit:u64)->Result<(u64,String)>{
    recovery_logical_input(file,file.reader(),limit)
}
#[cfg(windows)]
fn recovery_config_digest(file:&fs::File)->Result<blake3::Hash>{
 let mut hash=blake3::Hasher::new();
 recovery_chunks(file,cloudsync_transfer_io::file::Reader::new(file,0)?,1024*1024,|bytes|{hash.update(bytes);})?;
 Ok(hash.finalize())
}
#[cfg(windows)]
fn recovery_pinned_snapshot(file:&fs::File)->Result<String>{
 use protocol_digest::Digest;
 // The one-off recovery command supplies an external, fixed SHA-256 pin.
 let mut pin=protocol_digest::Sha256::new();
 recovery_chunks(file,cloudsync_transfer_io::file::Reader::new(file,0)?,16*1024*1024,|bytes|pin.update(bytes))?;
 Ok(::hex::encode(pin.finalize()))
}
#[cfg(windows)]
fn recovery_input(file:&fs::File,source:impl std::io::Read,limit:u64,mut pin:Option<&mut protocol_digest::Sha256>)->Result<RecoveryBytes>{
 use protocol_digest::Digest;
 // Only the explicitly pinned fixture needs a SHA-256 witness.
 let mut b3=blake3::Hasher::new();let mut s1=protocol_digest::Sha1::new();
 let size=recovery_chunks(file,source,limit,|bytes|{
  b3.update(bytes);s1.update(bytes);
  if let Some(h)=pin.as_mut(){h.update(bytes);}
 })?;
 Ok(RecoveryBytes{size,blake3:b3.finalize().to_hex().to_string(),sha1: ::hex::encode(s1.finalize())})
}
#[cfg(windows)]
fn recovery_chunks(file:&fs::File,source:impl std::io::Read,limit:u64,mut consume:impl FnMut(&[u8]))->Result<u64>{
 use std::io::Read;
 let before=file.metadata()?;ensure!(before.len()<=limit,"pending recovery local byte bound");
 let mut reader=source.take(limit.saturating_add(1));
 let mut buffer=[0u8;65536];let mut size=0u64;
 loop{let n=reader.read(&mut buffer)?;if n==0{break}size=size.checked_add(n as u64).context("pending recovery byte count")?;
  ensure!(size<=limit,"pending recovery byte bound");consume(&buffer[..n]);}
 ensure!(size==before.len(),"pending recovery local bytes incomplete");
 Ok(size)
}
#[cfg(windows)]
fn recovery_ordinary_canonical(path:&Path,dir:bool)->Result<PathBuf>{
 cloudsync_base::managed_local_security::ordinary(path,dir)?;
 for p in path.ancestors().skip(1).filter(|p|p.has_root()){cloudsync_base::managed_local_security::ordinary(p,true)?;}
 cloudsync_base::managed_local_security::local_ntfs(path)?;
 Ok(path.canonicalize()?)
}
#[cfg(windows)]
fn recovery_read_held(path:&Path)->Result<fs::File>{
 use std::os::windows::fs::OpenOptionsExt;
 use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
 let p=recovery_ordinary_canonical(path,false)?;
 let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
 cloudsync_base::managed_local_security::private_file_locked(&file)?;seed_only_held_path_matches(&file,&p)?;Ok(file)
}
#[cfg(windows)]
fn recovery_full_id(file:&fs::File)->Result<String>{
 use std::os::windows::io::AsRawHandle;
 use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO};
 let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
 ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"pending recovery physical identity unavailable");
 Ok(format!("{:016x}:{}",id.VolumeSerialNumber,id.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>()))
}
#[cfg(windows)]
fn recovery_directory(path:&Path,private:bool)->Result<fs::File>{
 let file=cloudsync_base::model::ordinary_directory_lease(path)?;
 seed_only_verify_parent(&file,path,private)?;Ok(file)
}
#[cfg(windows)]
fn recovery_original_sidecars(path:&Path)->Result<Vec<(fs::File,PathBuf,u64,&'static str)>>{
 use std::os::windows::fs::OpenOptionsExt;
 use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_ATTRIBUTES,FILE_SHARE_READ};
 let parent=path.parent().context("pending recovery DB parent")?;
 let mut held=Vec::new();
 for (leaf,size,id) in [("wps-sync.db-wal",0,"f850a56450a529f8:71932d0000000a000000000000000000"),("wps-sync.db-shm",32768,"f850a56450a529f8:72932d00000003000000000000000000")]{
  let side=parent.join(leaf);let canonical=recovery_ordinary_canonical(&side,false)?;
  let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&canonical)?;
  ensure!(f.metadata()?.len()==size&&recovery_full_id(&f)?==id,"pending recovery original sidecar changed");
  seed_only_held_path_matches(&f,&canonical)?;
  held.push((f,canonical,size,id));
 }
 ensure!(fs::symlink_metadata(parent.join("wps-sync.db-journal")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery rollback journal unknown");Ok(held)
}
#[cfg(windows)]
fn recovery_recheck_sidecars(path:&Path,held:&[(fs::File,PathBuf,u64,&str)])->Result<()>{
 ensure!(held.len()==2,"pending recovery sidecar leases unavailable");
 for (f,p,size,id) in held{
  seed_only_held_path_matches(f,p)?;
  ensure!(f.metadata()?.len()==*size&&recovery_full_id(f)?==*id,"pending recovery original sidecar changed");
 }
 ensure!(fs::symlink_metadata(path.with_file_name("wps-sync.db-journal")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery rollback journal unknown");Ok(())
}
#[cfg(windows)]
fn recovery_no_sidecars(path:&Path)->Result<()>{
 let leaf=path.file_name().context("pending recovery DB leaf")?.to_str().context("pending recovery DB leaf")?;
 let parent=path.parent().context("pending recovery DB parent")?;
 for suffix in ["-wal","-shm","-journal"]{
  ensure!(fs::symlink_metadata(parent.join(format!("{leaf}{suffix}"))).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery DB sidecar unknown");
 }Ok(())
}
fn recovery_remote_unknown(count:&str)->serde_json::Value{
 serde_json::json!({"state":"remote-unknown","remote_count":count,"candidate":null,"pending_preserved":true,"business_mutation_requested":false})
}
#[cfg(windows)]
pub fn seed_only_pending_recovery(config:&Config,args:&SeedOnlyPendingRecovery<'_>)->Result<serde_json::Value>{
 use rusqlite::OpenFlags;
 ensure!(args.bytes>0&&args.bytes<20*1024*1024&&cloudsync_base::ordinary_file::valid_digest(args.blake3)&&
  args.sha1.len()==40&&args.sha1.bytes().all(|b|b.is_ascii_hexdigit())&&args.sha256.len()==64&&args.sha256.bytes().all(|b|b.is_ascii_hexdigit())&&
  args.snapshot_sha256.len()==64&&args.snapshot_sha256.bytes().all(|b|b.is_ascii_hexdigit()),"pending recovery exact digests required");
 let options=Options::from_config(config)?;let (group,parent)=SeedOnlyScope::selection(&options)?;
 let scope=SeedOnlyScope::new_with_storage_policy(args.name.to_owned(),None,None,None,vec![],true)?;
 let root=recovery_ordinary_canonical(args.root,true)?;let state=recovery_ordinary_canonical(args.state,true)?;
 ensure!(root!=state&&!root.starts_with(&state)&&!state.starts_with(&root),"pending recovery overlapping root/state");
 let root_lease=seed_only_hold_archive_parent(&root)?;let state_lease=seed_only_hold_archive_parent(&state)?;
 ensure!(recovery_full_id(&root_lease)?=="f850a56450a529f8:068a2d00000006000000000000000000"&&recovery_full_id(&state_lease)?=="f850a56450a529f8:078a2d00000004000000000000000000","pending recovery owner root/state changed");
 ensure!(args.name=="wps-synthetic-96256.bin"&&args.bytes==96256&&args.sha256.eq_ignore_ascii_case("1697E7F13130094AA6E679F5778512958A3F97F35C723A7FB27C39DAF1EE9385")&&args.sha1.eq_ignore_ascii_case("925C34B64B10B8DAFF219D02199A34B126B24FC9")&&args.blake3.eq_ignore_ascii_case("4FA951DEB326C0875DC47C7BCCFC8472DCCD146468A0B3104A1C5BF9D3230193")&&args.snapshot_sha256.eq_ignore_ascii_case("2661CF094B1CAE2E6CC2CFB8582F1769346B3C0FBCBBF52D100CF51444A402B8"),"pending recovery exact synthetic scope refused");
 let snapshot=recovery_ordinary_canonical(args.snapshot,false)?;
 ensure!(snapshot.file_name().and_then(|s|s.to_str())==Some("wps-pending-reconcile.db")&&!snapshot.starts_with(&root)&&!snapshot.starts_with(&state),"pending recovery snapshot scope refused");
 let snapshot_parent=snapshot.parent().context("pending recovery snapshot parent")?;
 let snapshot_parent_lease=seed_only_hold_archive_parent(snapshot_parent)?;
 ensure!(recovery_full_id(&snapshot_parent_lease)?=="f850a56450a529f8:9d942d0000000c000000000000000000","pending recovery snapshot owner changed");
 let original=state.join("wps-sync.db");let sidecars=recovery_original_sidecars(&original)?;recovery_no_sidecars(&snapshot)?;
 let mut original_db=recovery_read_held(&original)?;let mut snapshot_db=recovery_read_held(&snapshot)?;
 let original_id=seed_only_source_identity(&original_db)?.1;let snapshot_id=seed_only_source_identity(&snapshot_db)?.1;
 ensure!(original_id=="f850a56450a529f8:67932d00000002000000000000000000"&&snapshot_id=="f850a56450a529f8:9f942d00000002000000000000000000"&&original_id!=snapshot_id,"pending recovery snapshot aliases original DB");
 let original_hash=recovery_pinned_snapshot(&original_db)?;
 let snapshot_hash=recovery_pinned_snapshot(&snapshot_db)?;
 ensure!(original_hash==snapshot_hash&&original_hash.eq_ignore_ascii_case(args.snapshot_sha256),"pending recovery stopped DB snapshot mismatch");
 // URI immutable mode on a distinct owner-supplied snapshot; neither original
 // nor snapshot is opened in writable SQLite mode, and no schema/pragma writes.
 let mut uri=reqwest::Url::from_file_path(args.snapshot).map_err(|_|anyhow!("pending recovery snapshot URI unavailable"))?;
 uri.set_query(Some("mode=ro&immutable=1"));
 let db=Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI)?;
 ensure!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision",[],|r|r.get::<_,i64>(0))?==1&&
  db.query_row("SELECT COUNT(*) FROM wps_base",[],|r|r.get::<_,i64>(0))?==0,"pending recovery journal not exact");
 let binding:String=db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
 let transform:String=db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0))?;
 ensure!(cloudsync_base::ordinary_file::valid_digest(&binding)&&transform=="off","pending recovery binding unavailable");
 let (id,path,rg,rp,name,eid,ever,hash,size,confirmed,version):(String,String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=
  db.query_row("SELECT id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?)))?;
 drop(db);
 ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit())&&rg==group&&rp==parent&&name==args.name&&eid==0&&ever==0&&
  confirmed.is_none()&&version.is_none()&&hash==args.blake3&&size==args.bytes,"pending recovery exact initial row unavailable");
 let (component,leaf)=path.rsplit_once('/').context("pending recovery mapped leaf")?;
 ensure!(leaf==args.name&&seed_only_local_component(component,parent)?==component&&path==format!("{component}/{}",args.name),"pending recovery mapped path invalid");
 ensure!(component=="CloudSync-ResumeLive-1797872470"&&id=="c801c1730cf84200bef2216cc633a9d7","pending recovery original row identity changed");
 let selected=root.join(component);let selected_lease=recovery_directory(&selected,false)?;
 ensure!(recovery_full_id(&selected_lease)?=="f850a56450a529f8:63932d00000002000000000000000000","pending recovery selected directory changed");
 let local=selected.join(args.name);let mut local_file=recovery_read_held(&local)?;
 let archive_dir=state.join("wps-upload-history-v1");let archive_parent=seed_only_hold_archive_parent(&archive_dir)?;
 let archive=archive_dir.join(format!("{id}.revision"));let mut archive_file=recovery_read_held(&archive)?;
 ensure!(recovery_full_id(&archive_parent)?=="f850a56450a529f8:6b932d00000002000000000000000000"&&recovery_full_id(&archive_file)?=="f850a56450a529f8:6c932d00000002000000000000000000"&&recovery_full_id(&local_file)?=="f850a56450a529f8:64932d00000002000000000000000000","pending recovery original/archive identity changed");
 use protocol_digest::Digest;
 let mut pin=protocol_digest::Sha256::new();
 let source=recovery_input(&archive_file,cloudsync_transfer_io::file::Reader::new(&archive_file,0)?,args.bytes,Some(&mut pin))?;
 let source_pin=::hex::encode(pin.finalize());
 ensure!(source.size==args.bytes&&source.blake3==args.blake3&&source.sha1.eq_ignore_ascii_case(args.sha1)&&source_pin.eq_ignore_ascii_case(args.sha256)&&
  recovery_bytes(&mut local_file,args.bytes)?==source,"pending recovery held source/archive mismatch");
 let client=WpsClient::from_config_seed_only_ephemeral_with_storage_policy(config,args.state,&[],true)?;
 let info=client.authenticate().map_err(|_|anyhow!("pending recovery sign-in unavailable"))?;
 let bound_root=Root{display:component.to_owned(),group_id:group,folder_id:parent};
 ensure!(scope_binding(&info,&options,&[bound_root])?==binding,"pending recovery authenticated binding mismatch");
 let observe=||->Result<(Root,Vec<WpsFile>)>{
  let (folder,files)=client.seed_only_test_folder(group,parent).map_err(|_|anyhow!("pending recovery metadata unknown"))?;
  let display=seed_only_local_component(&folder.name,parent)?;
  ensure!(display==component,"pending recovery mapped folder changed");
  Ok((Root{display,group_id:group,folder_id:parent},files))
 };
 let verify_local=|original_db:&mut fs::File,snapshot_db:&mut fs::File,archive_file:&mut fs::File,local_file:&mut fs::File|->Result<()>{
  seed_only_verify_parent(&root_lease,&root,true)?;seed_only_verify_parent(&state_lease,&state,true)?;
  seed_only_verify_parent(&selected_lease,&selected,false)?;seed_only_verify_parent(&archive_parent,&archive_dir,true)?;
  seed_only_verify_parent(&snapshot_parent_lease,snapshot_parent,true)?;
  recovery_recheck_sidecars(&original,&sidecars)?;recovery_no_sidecars(&snapshot)?;
  for (f,p) in [(&*original_db,&original),(&*snapshot_db,&snapshot),(&*archive_file,&archive),(&*local_file,&local)]{seed_only_held_path_matches(f,p)?;}
  ensure!(seed_only_source_identity(original_db)?.1==original_id&&seed_only_source_identity(snapshot_db)?.1==snapshot_id&&
   recovery_pinned_snapshot(&original_db)?==original_hash&&recovery_pinned_snapshot(&snapshot_db)?==snapshot_hash&&
   recovery_bytes(archive_file,args.bytes)?==source&&recovery_bytes(local_file,args.bytes)?==source,"pending recovery evidence changed");Ok(())
 };
 verify_local(&mut original_db,&mut snapshot_db,&mut archive_file,&mut local_file)?;
 let observed=observe();
 verify_local(&mut original_db,&mut snapshot_db,&mut archive_file,&mut local_file)?;
 let (_,files)=match observed{Ok(x)=>x,Err(_)=>return Ok(recovery_remote_unknown("unknown"))};
 if files.is_empty(){
  ensure!(args.readback.is_none(),"pending recovery readback candidate absent");
  return Ok(serde_json::json!({"state":"remote-empty-observed","remote_count":"0","candidate":null,"pending_preserved":true,"business_mutation_requested":false}));
 }
 let [file]=files.as_slice() else{return Ok(recovery_remote_unknown("other"))};
 let exact=|f:&WpsFile|f.id>0&&f.fver>0&&f.groupid==group&&f.parentid==parent&&f.fname==scope.name&&f.ftype=="file"&&!f.deleted&&
  f.fsize>=0&&f.fsize as u64==args.bytes&&f.fsha.len()==40&&f.fsha.eq_ignore_ascii_case(args.sha1);
 if !exact(file){return Ok(recovery_remote_unknown("1"))}
 let known=SeedOnlyScope::new_with_storage_policy(scope.name.clone(),Some(file.id),Some(file.fver),None,vec![],true)?;
 let digest=known.digest(&binding,component)?;
 let candidate=serde_json::json!({"file_id":file.id,"version":file.fver,"scope_digest":digest});
 let Some((expected_id,expected_version,expected_digest,output))=args.readback else{
  return Ok(serde_json::json!({"state":"remote-exact-candidate","remote_count":"1","candidate":candidate,"pending_preserved":true,"business_mutation_requested":false}));
 };
 ensure!(expected_id==file.id&&expected_version==file.fver&&expected_digest==digest,"pending recovery fresh candidate proof changed");
 let parent_out=recovery_ordinary_canonical(output.parent().context("pending recovery output parent")?,true)?;
 let out=parent_out.join(output.file_name().context("pending recovery output leaf")?);
 ensure!(out.file_name().and_then(|s|s.to_str())==Some(format!("{}.recovered-readback",scope.name).as_str())&&
  !parent_out.starts_with(&root)&&!root.starts_with(&parent_out)&&!parent_out.starts_with(&state)&&!state.starts_with(&parent_out)&&!parent_out.starts_with(snapshot_parent)&&!snapshot_parent.starts_with(&parent_out)&&
  fs::symlink_metadata(&out).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery output scope refused");
 let output_lease=seed_only_hold_archive_parent(&parent_out)?;
 ensure!(recovery_full_id(&output_lease)?=="f850a56450a529f8:9e942d00000006000000000000000000","pending recovery output owner changed");
 let verify=|stage:&Path,held:&fs::File|->Result<()>{
  seed_only_verify_parent(&output_lease,&parent_out,true)?;
  ensure!(stage.parent()==Some(parent_out.as_path()),"pending recovery stage outside actual output owner");
  seed_only_held_path_matches(held,stage)
 };
 let download=client.download_seed_only_owned_exact(group,file.id,args.bytes,|cap|{
  seed_only_verify_parent(&output_lease,&parent_out,true)?;
  let path=parent_out.join(format!(".cloudsync-download-{}",cloudsync_base::model::new_id()));
  let held=cloudsync_base::managed_local_security::open_move_io(&path,true)?;
  cloudsync_base::owned_native_final_stage::NativeOwnedFinalStage::bind_created(held,path,cap,&verify)
 },None)?;
 let checked=(||->Result<()>{
  let receipt=&download.receipt;
  ensure!(receipt.size==source.size&&receipt.stored_size==source.size&&receipt.hash==source.blake3&&receipt.stored_sha1.eq_ignore_ascii_case(&source.sha1),"pending recovery readback bytes differ");
  let (_,after)=observe()?;let [visible]=after.as_slice() else{bail!("pending recovery readback identity changed")};
  ensure!(exact(visible)&&visible.id==file.id&&visible.fver==file.fver,"pending recovery readback identity changed");
  verify_local(&mut original_db,&mut snapshot_db,&mut archive_file,&mut local_file)?;
  seed_only_verify_parent(&output_lease,&parent_out,true)?;
  ensure!(fs::symlink_metadata(&out).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery output appeared");
  Ok(())
 })();
 if let Err(error)=checked{
  download.abort().context("pending recovery unpublished candidate cleanup uncertain")?;
  return Err(error)
 }
 let(file_handle,stage,physical)=download.into_stage()?.into_held()?;
 seed_only_verify_parent(&output_lease,&parent_out,true)?;
 seed_only_held_path_matches(&file_handle,&stage)?;
 ensure!(fs::symlink_metadata(&out).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"pending recovery output appeared; candidate retained");
 cloudsync_base::managed_local_security::rename_locked(&file_handle,&out)?;
 seed_only_held_path_matches(&file_handle,&out)?;
 let mut held=SeedOnlyHeldDownload{file:file_handle,_parent:output_lease,path:out.clone(),physical};
 // Publication already verified the copy, synced stage and renamed handle.
 // Check it again only after the independent remote observation and local evidence review.
 let (_,final_rows)=observe()?;let [final_row]=final_rows.as_slice() else{bail!("pending recovery final identity changed")};
 ensure!(exact(final_row)&&final_row.id==file.id&&final_row.fver==file.fver,"pending recovery final identity changed");
 verify_local(&mut original_db,&mut snapshot_db,&mut archive_file,&mut local_file)?;
 let _=held.entry(&out,&source.blake3,source.size)?;
 Ok(serde_json::json!({"state":"recovered-observation-verified","remote_count":"1","candidate":candidate,
  "local_bytes":source.size,"local_sha256":source_pin,"local_blake3":source.blake3,"http_status":200,
  "pending_preserved":true,"business_mutation_requested":false}))
}
#[cfg(not(windows))]
pub fn seed_only_pending_recovery(_: &Config,_:&SeedOnlyPendingRecovery<'_>)->Result<serde_json::Value>{bail!("pending recovery requires Windows")}

// Commit response is a presence-aware hint, not a current storage receipt.
// Missing documented fields are not replaced by values from the request;
// only fresh authenticated metadata/readback can establish them.
fn validate_observed_commit_hint(h:&wps365_sdk::client::CommitIdentityHint,group:i64,parent:i64,name:&str,size:u64,sha1:&str)->Result<()>{
    ensure!(h.file_id>0&&h.version>0&&group>0&&parent>=0&&!name.is_empty()&&sha1.len()==40&&sha1.bytes().all(|b|b.is_ascii_hexdigit()),"saved-seed response identity unavailable");
    ensure!(h.group_id.is_none_or(|v|v==group)&&h.parent_id.is_none_or(|v|v==parent)&&
        h.name.as_deref().is_none_or(|v|v==name)&&h.size.is_none_or(|v|v==size)&&
        h.sha1.as_deref().is_none_or(|v|v.is_empty()||(v.len()==40&&v.bytes().all(|b|b.is_ascii_hexdigit())&&v.eq_ignore_ascii_case(sha1))),
        "saved-seed explicit commit hint mismatched; retain unconfirmed revision");
    Ok(())
}

#[cfg(test)]
mod observed_commit_hint_tests {
 use super::*;
 use wps365_sdk::client::CommitIdentityHint;
 #[test]
 fn documented_partial_commit_hint_requires_positive_identity_and_refuses_explicit_disagreement(){
  let sha="a".repeat(40);
  let h=CommitIdentityHint{file_id:11,version:3,group_id:None,parent_id:None,name:None,size:None,sha1:None};
  assert!(validate_observed_commit_hint(&h,7,9,"file",12,&sha).is_ok());
  let exact=CommitIdentityHint{group_id:Some(7),parent_id:Some(9),name:Some("file".into()),size:Some(12),sha1:Some(sha.clone()),..h.clone()};
  assert!(validate_observed_commit_hint(&exact,7,9,"file",12,&sha).is_ok());
  for wrong in [
   CommitIdentityHint{version:0,..h.clone()},CommitIdentityHint{file_id:0,..h.clone()},
   CommitIdentityHint{group_id:Some(8),..h.clone()},CommitIdentityHint{parent_id:Some(0),..h.clone()},
   CommitIdentityHint{name:Some("other".into()),..h.clone()},CommitIdentityHint{size:Some(0),..h.clone()},
   CommitIdentityHint{sha1:Some("b".repeat(40)),..h.clone()},
  ] {assert!(validate_observed_commit_hint(&wrong,7,9,"file",12,&sha).is_err());}
 }
}

fn current_upload_metadata_matches(h:&wps365_sdk::client::CommitIdentityHint,m:&wps365_sdk::client::CommitMetadataObservation,group:i64,parent:i64,name:&str,stored_size:u64,stored_sha1:&str,existing:Option<(i64,i64)>)->Result<bool>{
 validate_observed_commit_hint(h,group,parent,name,stored_size,stored_sha1)?;
 for (valid,field) in [
    (m.file_id==h.file_id,"file-id"), (m.version==h.version,"version"),
    (m.group_id==group,"group"), (m.parent_id==Some(parent),"parent"),
    (m.name.as_deref()==Some(name),"name"), (m.size==Some(stored_size),"size"),
    (m.kind.as_deref()==Some("file"),"kind"), (m.deleted==Some(false),"live"),
    (m.mtime.is_some(),"mtime"),
    (existing.is_none_or(|(id,_)|id==m.file_id),"update-id"),
    (existing.is_none_or(|(_,version)|version>0&&m.version>version),"update-version"),
 ] {
    if !valid {return Err(MetadataMismatch(field).into())}
 }
 if let Some(sha)=m.sha1.as_deref().filter(|v|!v.is_empty()){ensure!(sha.eq_ignore_ascii_case(stored_sha1),"ordinary committed metadata checksum mismatch");Ok(false)}
 else{Ok(true)}
}
#[cfg(windows)]
struct OrdinaryCommitReadLease{
 provider_source:Option<upload_confirmation::ProviderSource>,
 local_path:PathBuf,local_parent:fs::File,local_file:fs::File,local_id:String,
 archive_path:PathBuf,archive_parent:fs::File,archive_file:ExclusiveStage,archive_id:String,
 expected:RecoveryBytes,
}
#[cfg(windows)]
fn ordinary_commit_hold_directory(path:&Path,private:bool)->Result<fs::File>{
 use std::os::windows::fs::OpenOptionsExt;
 use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
 let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
  .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
 seed_only_verify_parent(&f,path,private)?;Ok(f)
}
#[cfg(windows)]
impl OrdinaryCommitReadLease{
 fn verify(&mut self)->Result<()>{
  let local_parent=self.local_path.parent().context("ordinary commit original parent")?;
  let archive_parent=self.archive_path.parent().context("ordinary commit archive parent")?;
  let local_id=if let Some(source)=&self.provider_source {
      source.verify(&self.local_path,&self.local_parent,&self.local_file)?
  }else{
      seed_only_verify_parent(&self.local_parent,local_parent,false)?;
      seed_only_held_path_matches(&self.local_file,&self.local_path)?;
      seed_only_source_identity(&self.local_file)?.1
  };
  seed_only_verify_parent(&self.archive_parent,archive_parent,true)?;
  seed_only_held_path_matches(&self.archive_file,&self.archive_path)?;
  ensure!(local_id==self.local_id&&seed_only_source_identity(&self.archive_file)?.1==self.archive_id&&
      recovery_logical_bytes(&self.local_file,self.expected.size)?==(self.expected.size,self.expected.blake3.clone())&&
      recovery_logical_exclusive(&self.archive_file,self.expected.size)?==(self.expected.size,self.expected.blake3.clone()),
      "ordinary commit held original or archive changed; retain pending");Ok(())
 }
}
#[cfg(not(windows))]
struct OrdinaryCommitReadLease;
#[cfg(not(windows))]
impl OrdinaryCommitReadLease{fn verify(&mut self)->Result<()>{bail!("ordinary held commit readback unsupported")}}

fn update_version_confirmed(
    existing: &RemoteNode,
    committed: &WpsFile,
    expected_size: u64,
    expected_sha1: &str,
) -> bool {
    if committed.id != existing.id {
        return false;
    }
    if committed.fver > existing.fver {
        return true;
    }
    let valid_sha1 =
        |s: &str| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
    existing.fver > 0
        && committed.fver == existing.fver
        && existing.size == expected_size
        && valid_sha1(&existing.fsha)
        && valid_sha1(expected_sha1)
        && existing.fsha.eq_ignore_ascii_case(expected_sha1)
}

#[cfg(test)]
mod update_version_dedup_tests {
    use super::*;

    fn mk_node(id: i64, fver: i64, size: u64, fsha: &str) -> RemoteNode {
        RemoteNode {
            path: "root/a.txt".into(),
            group_id: 1,
            id,
            parent_id: 2,
            remote_name: "a.txt".into(),
            kind: "file".into(),
            size,
            mtime: 100,
            fver,
            fsha: fsha.into(),
            is_root: false,
        }
    }

    fn mk_file(id: i64, fver: i64, size: i64, fsha: &str) -> WpsFile {
        WpsFile {
            id,
            groupid: 1,
            parentid: 2,
            fname: "a.txt".into(),
            ftype: "file".into(),
            fsize: size,
            fver,
            fsha: fsha.into(),
            ..WpsFile::default()
        }
    }

    #[test]
    fn allows_equal_version_only_on_proved_same_content_dedup() {
        let sha = "b817676ac5bb53217c0869be4dad665f88dbc6df";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let existing = mk_node(42, 1, 17200, sha);
        let committed_same = mk_file(42, 1, 17200, sha);
        assert!(update_version_confirmed(&existing, &committed_same, 17200, sha));

        // Advanced version is always accepted for matching object id.
        let committed_next = mk_file(42, 2, 17200, other);
        assert!(update_version_confirmed(&existing, &committed_next, 17200, other));

        // Different id is rejected.
        let wrong_id = mk_file(43, 2, 17200, sha);
        assert!(!update_version_confirmed(&existing, &wrong_id, 17200, sha));

        // Equal version with differing/empty existing SHA-1 or differing size must reject.
        assert!(!update_version_confirmed(&mk_node(42, 1, 17200, other), &committed_same, 17200, sha));
        assert!(!update_version_confirmed(&mk_node(42, 1, 17200, ""), &committed_same, 17200, sha));
        assert!(!update_version_confirmed(&mk_node(42, 1, 17201, sha), &committed_same, 17200, sha));
        assert!(!update_version_confirmed(&existing, &mk_file(42, 0, 17200, sha), 17200, sha));
    }
}

#[cfg(test)]
mod ordinary_stable_commit_metadata_tests {
 use super::*;
 use wps365_sdk::client::{CommitIdentityHint,CommitMetadataObservation};
 #[test]
 fn ordinary_metadata_empty_sha1_is_unavailable_but_not_a_mismatch(){
  let sha="a".repeat(40);let hint=CommitIdentityHint{file_id:11,version:8,group_id:None,parent_id:None,name:None,size:None,sha1:Some(String::new())};
  let m=CommitMetadataObservation{file_id:11,version:8,group_id:3,parent_id:Some(4),name:Some("file".into()),size:Some(3),sha1:Some(String::new()),kind:Some("file".into()),deleted:Some(false),mtime:Some(100)};
  assert!(validate_observed_commit_hint(&hint,3,4,"file",3,&sha).is_ok());
  assert!(current_upload_metadata_matches(&hint,&m,3,4,"file",3,&sha,None).unwrap());
  assert!(current_upload_metadata_matches(&hint,&CommitMetadataObservation{sha1:None,..m.clone()},3,4,"file",3,&sha,None).unwrap());
  assert!(!current_upload_metadata_matches(&hint,&CommitMetadataObservation{sha1:Some(sha.clone()),..m.clone()},3,4,"file",3,&sha,None).unwrap());
  for wrong in [" ","bad","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"] {
   assert!(validate_observed_commit_hint(&CommitIdentityHint{sha1:Some(wrong.into()),..hint.clone()},3,4,"file",3,&sha).is_err());
   assert!(current_upload_metadata_matches(&hint,&CommitMetadataObservation{sha1:Some(wrong.into()),..m.clone()},3,4,"file",3,&sha,None).is_err());
  }
  assert!(current_upload_metadata_matches(&hint,&CommitMetadataObservation{file_id:12,..m.clone()},3,4,"file",3,&sha,None).is_err());
 }
 #[test]
 fn ordinary_metadata_confirms_large_exact_hash_without_readback_and_rejects_missing_identity(){
  let sha="a".repeat(40);let large=96*1024*1024u64;
  let hint=CommitIdentityHint{file_id:11,version:8,group_id:None,parent_id:None,name:None,size:None,sha1:None};
  let m=CommitMetadataObservation{file_id:11,version:8,group_id:3,parent_id:Some(4),name:Some("file".into()),size:Some(large),sha1:Some(sha.clone()),kind:Some("file".into()),deleted:Some(false),mtime:Some(100)};
  let check=|m:&CommitMetadataObservation|current_upload_metadata_matches(&hint,m,3,4,"file",large,&sha,Some((11,7)));
  assert!(!check(&m).unwrap());
  assert!(check(&CommitMetadataObservation{sha1:None,..m.clone()}).unwrap());
  for wrong in [
   CommitMetadataObservation{mtime:None,..m.clone()},
   CommitMetadataObservation{version:7,..m.clone()},
   CommitMetadataObservation{parent_id:None,..m.clone()},
   CommitMetadataObservation{size:None,..m.clone()},
   CommitMetadataObservation{sha1:Some("b".repeat(40)),..m.clone()},
   CommitMetadataObservation{deleted:None,..m.clone()},
  ]{assert!(check(&wrong).is_err());}
 }
}

// A target with a still-unverified mutation cannot safely submit another
// upload just because the next scan has a different hash, expected version,
// local path or observed remote ID. The existing Workspace binding scopes
// this database. Match the exact local path, exact remote namespace, or
// the same known positive remote object ID within the same group.
// These are exact stored path/name comparisons, not a case-folding or alias
// proof for an unresolved create with no known remote ID.
// Return the original archive identity, never reconstruct it from today's file.
fn pending_upload_revision_for_target(db:&Connection,path:&str,group:i64,parent:i64,name:&str,expected_id:i64)->Result<Option<UploadRevision>>{
 ensure!(model::valid_path(path)&&group>0&&parent>=0&&!name.is_empty()&&expected_id>=0,"invalid pending upload target");
 Ok(db.query_row(
  "SELECT id,hash,size FROM wps_upload_revision WHERE
   (confirmed_id IS NULL OR confirmed_ver IS NULL
    OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
    OR confirmed_id<=0 OR confirmed_ver<=0)
   AND (path=?1 OR (group_id=?2 AND parent_id=?3 AND remote_name=?4)
    OR (?5>0 AND group_id=?2 AND expected_id=?5))
   ORDER BY id LIMIT 1",
  params![path,group,parent,name,expected_id],
  |r|Ok(UploadRevision{id:r.get(0)?,hash:r.get(1)?,size:r.get(2)?})).optional()?)
}

// Read-only decision for ordinary sync actions that would replace or delete
// a selected target. The local relation uses the existing exact slash-delimited
// logical paths, not a textual prefix or a guessed case/alias mapping. For a
// directory action also match actual snapshot descendants by their exact WPS
// namespace or known stable positive ID within the same group. No remote I/O.
fn has_pending_upload_revisions(db:&Connection)->Result<bool>{
 Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision
   WHERE confirmed_id IS NULL OR confirmed_ver IS NULL
    OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
    OR confirmed_id<=0 OR confirmed_ver<=0)",[],|r|r.get(0))?)
}
fn pending_upload_subtree_intersects(db:&Connection,prefix:&str,remote:&BTreeMap<String,RemoteNode>,target_dir:Option<(i64,i64)>)->Result<bool>{
 ensure!(model::valid_path(prefix),"invalid pending upload subtree");
 let slash_prefix=format!("{prefix}/");
 let mut statement=db.prepare("SELECT path,group_id,parent_id,remote_name,expected_id FROM wps_upload_revision
   WHERE confirmed_id IS NULL OR confirmed_ver IS NULL
    OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
    OR confirmed_id<=0 OR confirmed_ver<=0")?;
 let mut rows=statement.query([])?;
 while let Some(row)=rows.next()? {
  let path:String=row.get(0)?;let group:i64=row.get(1)?;let parent:i64=row.get(2)?;
  let name:String=row.get(3)?;let id:i64=row.get(4)?;
  if is_descendant(&path,prefix){return Ok(true)}
  // An unresolved create can be absent from the listing. Its persisted
  // positive parent ID still proves intersection with the target directory
  // or an observed descendant directory in the same positive group.
  if group>0&&parent>0&&target_dir==Some((group,parent)){return Ok(true)}
  if remote.range::<str, _>((std::ops::Bound::Included(slash_prefix.as_str()), std::ops::Bound::Unbounded)).take_while(|(p,_)|p.starts_with(&slash_prefix)).any(|(_,n)|!n.is_root&&n.group_id==group&&
       ((id>0&&n.id==id)||(n.parent_id==parent&&n.remote_name==name)||
        (group>0&&parent>0&&n.kind=="dir"&&n.id==parent))){return Ok(true)}
 }
 Ok(false)
}
fn ensure_pending_upload_action_clear(db:&Connection,path:&str,group:i64,parent:i64,name:&str,id:i64,subtree:Option<(&BTreeMap<String,RemoteNode>,bool)>)->Result<()>{
 if pending_upload_revision_for_target(db,path,group,parent,name,id)?.is_some(){
    return Err(super::startup::reconciliation_required("Unconfirmed WPS upload intersects this target; reconcile before replacing or deleting it"));
 }
 if let Some((remote,target_is_dir))=subtree{
  if pending_upload_subtree_intersects(db,path,remote,(target_is_dir&&group>0&&id>0).then_some((group,id)))?{
    return Err(super::startup::reconciliation_required("Unconfirmed WPS upload intersects this subtree; reconcile before replacing or deleting it"));
  }
 }
 Ok(())
}

// Read-only planner decision. An old baseline and the current observed
// remote node can name different actual namespaces; check both instead of
// letting baseline bookkeeping discard a pending target's prior provenance.
// No current node/valid scoped identity is required for exact local-path
// retention. No fabricated ID, case-folding, or remote query.
fn pending_planner_bookkeeping(db:&Connection,path:&str,base:Option<&Baseline>,node:Option<&RemoteNode>,remote:&BTreeMap<String,RemoteNode>,subtree:bool)->Result<bool>{
 ensure!(model::valid_path(path),"invalid pending bookkeeping path");
 let exact:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE path=?1 AND
  (confirmed_id IS NULL OR confirmed_ver IS NULL OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer' OR confirmed_id<=0 OR confirmed_ver<=0))",[path],|r|r.get(0))?;
 if exact{return Ok(true)}
 if let Some(b)=base{
  if b.group_id>0&&b.parent_id>=0&&b.remote_id>=0&&!b.remote_name.is_empty()&&
     pending_upload_revision_for_target(db,path,b.group_id,b.parent_id,&b.remote_name,b.remote_id)?.is_some(){return Ok(true)}
  if subtree&&b.kind=="dir"&&b.group_id>0&&b.remote_id>0&&pending_upload_subtree_intersects(db,path,remote,Some((b.group_id,b.remote_id)))?{return Ok(true)}
 }
 if let Some(n)=node{
  if n.group_id>0&&n.parent_id>=0&&n.id>=0&&!n.remote_name.is_empty()&&
     pending_upload_revision_for_target(db,path,n.group_id,n.parent_id,&n.remote_name,n.id)?.is_some(){return Ok(true)}
  if subtree&&n.kind=="dir"&&n.group_id>0&&n.id>0&&pending_upload_subtree_intersects(db,path,remote,Some((n.group_id,n.id)))?{return Ok(true)}
 }
 if subtree&&pending_upload_subtree_intersects(db,path,remote,None)?{return Ok(true)}
 Ok(false)
}

// Child writes resolve their remote parent from the stored baseline. If an
// unresolved upload deferred a directory topology change, no descendant may
// consume that retained, stale parent identity. Exact unchanged directory
// identity (not merely a matching display path) remains usable by children.
fn deferred_planner_directory_topology(base:Option<&Baseline>,node:Option<&RemoteNode>)->bool{
 let old_dir=base.is_some_and(|b|b.kind=="dir");
 let new_dir=node.is_some_and(|n|n.kind=="dir");
 if !old_dir&&!new_dir{return false}
 !matches!((base,node),(Some(b),Some(n)) if old_dir&&new_dir&&
    b.group_id>0&&b.remote_id>0&&b.parent_id>=0&&!b.remote_name.is_empty()&&
    b.group_id==n.group_id&&b.remote_id==n.id&&b.parent_id==n.parent_id&&b.remote_name==n.remote_name)
}
// An incomplete local scan never proves absence. Protect an exact held
// path, its entire unknown subtree, and ancestors whose topology could
// mutate it; do not withhold independent sibling file transfers.
fn scan_hold_intersects(held:&BTreeSet<String>,path:&str)->bool{
    if held.is_empty(){return false}
    let fold=|value:&str| if cfg!(windows){value.to_lowercase()}else{value.to_owned()};
    let path=fold(path);
    held.iter().any(|name|{
        let name=fold(name);
        path==name || path.strip_prefix(&name).is_some_and(|tail|tail.starts_with('/'))
            || name.strip_prefix(&path).is_some_and(|tail|tail.starts_with('/'))
    })
}

#[cfg(test)]
#[test]
fn scan_deferred_paths_protect_only_exact_subtree_ancestors_and_aliases(){
    let held=BTreeSet::from(["Root/dir/held".into(),"Root/dir/held.strm".into(),"Root/dir/held.strma".into()]);
    for path in ["Root","Root/dir","Root/dir/held","Root/dir/held/child","Root/dir/held.strm","Root/dir/held.strma"]{assert!(scan_hold_intersects(&held,path),"{path}");}
    for path in ["Root/other","Root/dir/held2","Root/dir/sibling","Root/dir/held.strmb"]{assert!(!scan_hold_intersects(&held,path),"{path}");}
    #[cfg(windows)] assert!(scan_hold_intersects(&held,"root/DIR/HELD"));
}
fn planner_path_skipped(skip:&BTreeSet<String>,path:&str)->bool{
 if skip.is_empty(){return false}
 if skip.contains(path){return true}
 let mut cursor=path;
 while let Some((parent,_))=cursor.rsplit_once('/'){
  if skip.contains(parent){return true}
  cursor=parent;
 }
 false
}

// Before a rename/move, both actual namespaces must be free of unresolved
// upload evidence. When the old group changes, the source ID is not evidence
// of identity in the other group. Check the intermediate rename namespace too
// if the operation will rename in the old parent before moving.
fn ensure_pending_file_rename_clear(db:&Connection,old_path:&str,old_group:i64,old_parent:i64,old_name:&str,old_id:i64,new_path:&str,new_group:i64,new_parent:i64,new_name:&str,new_id:i64,rename_then_move:bool)->Result<()>{
 ensure_pending_upload_action_clear(db,old_path,old_group,old_parent,old_name,old_id,None)?;
 ensure_pending_upload_action_clear(db,new_path,new_group,new_parent,new_name,new_id,None)?;
 if rename_then_move{
  ensure_pending_upload_action_clear(db,old_path,old_group,old_parent,new_name,old_id,None)?;
 }
 Ok(())
}

// Read only. A pending observation, including a partially populated confirmation,
// cannot manufacture original-commit provenance or be hidden by older history.
// New upload receipts carry only source/attempt evidence, never a whole-file
// local history payload. Old revisions lacking this explicit marker continue
// to require their original private archives.
fn metadata_only_upload_revision(db:&Connection,id:&str)->Result<bool>{
    let present:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='wps_meta')",[],|r|r.get(0))?;
    if !present{return Ok(false)}
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",[format!("upload_source_v2_{id}")],|r|r.get(0))?)
}

fn confirmed_upload_history_id(db:&Connection,path:&str,group:i64,parent:i64,name:&str,hash:&str,size:u64,remote_id:i64,remote_version:i64)->Result<Option<String>>{
 ensure!(group>0&&parent>=0&&remote_id>0&&remote_version>0,"invalid observed upload identity");
 let unresolved:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE path=?1 AND group_id=?2 AND parent_id=?3 AND remote_name=?4 AND hash=?5 AND size=?6 AND (confirmed_id IS NULL OR confirmed_ver IS NULL) AND (expected_id=0 OR expected_id=?7) AND expected_ver<?8)",params![path,group,parent,name,hash,size,remote_id,remote_version],|v|v.get(0))?;
 ensure!(!unresolved,"Observed bytes match a pending upload revision; original commit is unverified, retain pending and archive for recovery");
 let mut st=db.prepare("SELECT id FROM wps_upload_revision WHERE path=?1 AND group_id=?2 AND parent_id=?3 AND remote_name=?4 AND hash=?5 AND size=?6 AND confirmed_id=?7 AND confirmed_ver>0 AND confirmed_ver<=?8 ORDER BY confirmed_ver DESC,id")?;
 let mut rows=st.query(params![path,group,parent,name,hash,size,remote_id,remote_version])?;
 while let Some(row)=rows.next()?{let id:String=row.get(0)?;if !metadata_only_upload_revision(db,&id)?{return Ok(Some(id))}}
 Ok(None)
}

#[cfg(test)]
mod ordinary_upload_provenance_tests{
 use super::*;
 #[test]
 fn metadata_only_confirmed_receipt_cannot_masquerade_as_legacy_archive(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('old','root/file',1,2,'file',3,1,'hash',7,3,2);
    INSERT INTO wps_upload_revision VALUES('new','root/file',1,2,'file',3,2,'hash',7,3,3);
    INSERT INTO wps_meta VALUES('upload_source_v2_new','metadata-only');").unwrap();
  assert!(metadata_only_upload_revision(&db,"new").unwrap());
  assert!(!metadata_only_upload_revision(&db,"old").unwrap());
  assert_eq!(confirmed_upload_history_id(&db,"root/file",1,2,"file","hash",7,3,3).unwrap(),Some("old".into()));
  db.execute("DELETE FROM wps_upload_revision WHERE id='old'",[]).unwrap();
  assert_eq!(confirmed_upload_history_id(&db,"root/file",1,2,"file","hash",7,3,3).unwrap(),None);
  db.execute("UPDATE wps_upload_revision SET confirmed_id=NULL,confirmed_ver=NULL WHERE id='new'",[]).unwrap();
  assert!(confirmed_upload_history_id(&db,"root/file",1,2,"file","hash",7,3,3).is_err());
 }
 #[test]
 fn unresolved_upload_target_blocks_new_version_new_bytes_and_alias_but_not_unrelated(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('old-update','root/file',1,2,'file',3,4,'old-hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('old-create','root/new',1,2,'new',0,0,'new-hash',11,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('partial','root/partial',1,2,'partial',5,1,'partial-hash',12,5,NULL);
    INSERT INTO wps_upload_revision VALUES('invalid-confirm','root/invalid',1,2,'invalid',8,1,'invalid-hash',15,0,2);
    INSERT INTO wps_upload_revision VALUES('text-confirm','root/text',1,2,'text',13,1,'text-hash',16,'not-an-integer',3);
    INSERT INTO wps_upload_revision VALUES('real-confirm','root/real',1,2,'real',14,1,'real-hash',17,14,2.5);
    INSERT INTO wps_upload_revision VALUES('blob-confirm','root/blob',1,2,'blob',15,1,'blob-hash',18,X'01',3);
    INSERT INTO wps_upload_revision VALUES('confirmed','root/done',1,2,'done',9,2,'done-hash',9,9,3);").unwrap();
  let lookup=|path:&str,group,parent,name:&str,id|pending_upload_revision_for_target(&db,path,group,parent,name,id).unwrap();
  // The current caller hash/version are intentionally not query keys. The
  // returned identity is the original archive, not today's edited bytes.
  let old=lookup("root/file",1,2,"file",3).unwrap();
  assert_eq!((old.id.as_str(),old.hash.as_str(),old.size),("old-update","old-hash",7));
  assert_eq!(lookup("root/file",1,2,"renamed",99).unwrap().id,"old-update");
  assert_eq!(lookup("different/path",1,2,"file",77).unwrap().id,"old-update");
  assert_eq!(lookup("other/moved",1,42,"other-name",3).unwrap().id,"old-update");
  assert_eq!(lookup("fresh/local",1,2,"new",71).unwrap().id,"old-create");
  assert_eq!(lookup("same/path/new-parent",1,2,"partial",5).unwrap().id,"partial");
  assert_eq!(lookup("root/invalid",1,2,"invalid",8).unwrap().id,"invalid-confirm");
  assert_eq!(lookup("root/text",1,2,"text",13).unwrap().id,"text-confirm");
  assert_eq!(lookup("root/real",1,2,"real",14).unwrap().id,"real-confirm");
  assert_eq!(lookup("root/blob",1,2,"blob",15).unwrap().id,"blob-confirm");
  assert!(lookup("elsewhere/file",9,2,"file",3).is_none());
  assert!(lookup("elsewhere/file",1,6,"file",77).is_none());
  assert!(lookup("root/done",1,2,"done",9).is_none());
  assert!(lookup("root/other",1,2,"other",99).is_none());
  let count:i64=db.query_row("SELECT COUNT(*) FROM wps_upload_revision",[],|r|r.get(0)).unwrap();
  assert_eq!(count,8);
  let still_pending:(Option<i64>,Option<i64>,String,u64)=db.query_row(
   "SELECT confirmed_id,confirmed_ver,hash,size FROM wps_upload_revision WHERE id='old-update'",[],
   |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
  assert_eq!(still_pending,(None,None,"old-hash".to_owned(),7));
 }
 #[test]
 fn unresolved_upload_action_preflight_holds_exact_target_and_truthful_subtree_only(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('child','root/tree/child',1,10,'child',3,4,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('moved','elsewhere/old',2,20,'old',42,7,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('create','elsewhere/new',3,77,'new',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('confirmed','root/safe/child',1,11,'child',8,2,'hash',7,8,3);").unwrap();
  let mut remote=BTreeMap::new();
  let node=|path:&str,group,id,parent,name:&str|RemoteNode::from_file(path.into(),
   &WpsFile{id,groupid:group,parentid:parent,fname:name.into(),ftype:"file".into(),fver:9,..WpsFile::default()},parent,false);
  for n in [
   node("root/moved/renamed",2,42,99,"renamed"),
   node("root/create/new",3,55,77,"new"),
   node("root/other/renamed",9,42,99,"renamed"),
   node("root/treehouse/child",1,88,12,"child"),
  ]{remote.insert(n.path.clone(),n);}
  let check=|path:&str,group,parent,name:&str,id,subtree:bool|
   ensure_pending_upload_action_clear(&db,path,group,parent,name,id,subtree.then_some((&remote,true)));
  assert!(check("root/tree/child",1,10,"child",3,false).is_err());
  assert!(check("other/path",1,10,"child",88,false).is_err());
  assert!(check("root/tree",1,2,"tree",2,true).is_err());
  assert!(check("root/moved",2,2,"moved",7,true).is_err());
  assert!(check("root/create",3,2,"create",9,true).is_err());
  assert!(check("root/treehouse",1,2,"treehouse",100,true).is_ok());
  assert!(check("root/other",9,2,"other",11,true).is_ok());
  assert!(check("root/safe",1,2,"safe",12,true).is_ok());
  assert!(check("root/unrelated",1,2,"unrelated",13,false).is_ok());
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),3);
  assert_eq!(db.query_row("SELECT hash FROM wps_upload_revision WHERE id='child'",[],|r|r.get::<_,String>(0)).unwrap(),"hash");
 }
 #[test]
 fn absent_pending_file_intersects_only_proved_positive_directory_parent(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('target-create','old/target/file',1,55,'file',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('child-create','old/child/file',2,77,'file',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('zero-parent','old/zero/file',3,0,'file',0,0,'hash',7,NULL,NULL);").unwrap();
  let mut remote=BTreeMap::new();
  for (path,group,id,ftype) in [("root/tree/dir",2,77,"folder"),("root/other/dir",9,77,"folder"),("root/fileid/node",2,77,"file"),("root/zero/dir",3,0,"folder")] {
   let n=RemoteNode::from_file(path.into(),&WpsFile{id,groupid:group,parentid:4,fname:"node".into(),ftype:ftype.into(),fver:9,..WpsFile::default()},4,false);
   remote.insert(n.path.clone(),n);
  }
  let check=|path:&str,group,id,is_dir|ensure_pending_upload_action_clear(&db,path,group,4,"target",id,Some((&remote,is_dir)));
  assert!(check("root/target",1,55,true).is_err());
  assert!(check("root/target",9,55,true).is_ok());
  assert!(check("root/target",1,55,false).is_ok());
  assert!(check("root/tree",2,66,true).is_err());
  assert!(check("root/other",9,66,true).is_ok());
  assert!(check("root/fileid",2,66,true).is_ok());
  assert!(check("root/zero",3,0,true).is_ok());
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),3);
 }
 #[test]
 fn pending_file_rename_guard_checks_old_new_and_intermediate_exact_scope(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('old','other/old',1,11,'old',51,2,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('new','other/new',2,22,'new',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('intermediate','other/intermediate',3,33,'new',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('path','root/path',4,44,'path',0,0,'hash',7,NULL,NULL);").unwrap();
  let check=|old_path,old_group,old_parent,old_name,old_id,new_path,new_group,new_parent,new_name,new_id,intermediate|
   ensure_pending_file_rename_clear(&db,old_path,old_group,old_parent,old_name,old_id,new_path,new_group,new_parent,new_name,new_id,intermediate);
  assert!(check("root/old",1,99,"renamed",51,"root/new",9,99,"new",0,false).is_err());
  assert!(check("root/old",1,11,"old",99,"root/new",9,99,"new",0,false).is_err());
  assert!(check("root/old",9,99,"old",51,"root/new",2,22,"new",0,false).is_err());
  assert!(check("root/old",3,33,"old",51,"root/new",9,99,"new",0,true).is_err());
  assert!(check("root/old",3,33,"old",51,"root/new",9,99,"new",0,false).is_ok());
  assert!(check("root/path",9,99,"old",51,"root/new",9,99,"new",0,false).is_err());
  assert!(check("root/old",9,99,"old",51,"root/path",9,99,"new",0,false).is_err());
  assert!(check("root/old",9,11,"old",51,"root/new",9,22,"new",0,true).is_ok());
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),4);
 }
 #[test]
 fn rename_namespace_rebind_preserves_old_content_witness_on_changed_remote(){
  let local=Entry{kind:"file".into(),hash:"old-local".into(),size:7,modified:5,file_key:"local-key".into(),..Entry::default()};
  let old=WpsFile{id:51,groupid:1,parentid:11,fname:"old".into(),ftype:"file".into(),fsize:7,fver:2,mtime:12,fsha:"a".repeat(40),..WpsFile::default()};
  let mut base=Baseline::from_parts(&local,&old,11);
  base.upload_revision=Some(UploadRevision{id:"old-revision".into(),hash:"old-local".into(),size:7});
  let renamed=|sha:String,version,size,mtime,group|RemoteNode::from_file("root/new".into(),
   &WpsFile{id:51,groupid:group,parentid:22,fname:"new".into(),ftype:"file".into(),fsize:size,fver:version,mtime,fsha:sha,..WpsFile::default()},22,false);
  let same=renamed("A".repeat(40),3,7,13,1);
  let (r,verified)=rebind_rename_baseline(&base,&same,&local).unwrap();
  assert!(verified&&matches_base_remote(&r,&same)&&r.local_matches(&local));
  assert_eq!((r.parent_id,r.remote_name.as_str()),(22,"new"));
  let changed=renamed("b".repeat(40),4,9,14,1);
  let (r,verified)=rebind_rename_baseline(&base,&changed,&local).unwrap();
  assert!(!verified&&!matches_base_remote(&r,&changed)&&r.local_matches(&local));
  assert_eq!((r.fver,r.remote_mtime,r.remote_size,r.fsha.as_str()),(2,12,7,base.fsha.as_str()));
  assert_eq!((r.parent_id,r.remote_name.as_str()),(22,"new"));
  let edited=Entry{hash:"edited-local".into(),..local.clone()};
  let (r,verified)=rebind_rename_baseline(&base,&changed,&edited).unwrap();
  assert!(!verified&&!r.local_matches(&edited)&&!matches_base_remote(&r,&changed));
  let missing=renamed(String::new(),5,7,15,1);
  let (r,verified)=rebind_rename_baseline(&base,&missing,&local).unwrap();
  assert!(!verified&&!matches_base_remote(&r,&missing));
  let other_group=renamed("b".repeat(40),4,9,14,2);
  let (r,verified)=rebind_rename_baseline(&base,&other_group,&local).unwrap();
  assert!(!verified&&!matches_base_remote(&r,&other_group));
  assert_eq!(r.group_id,2);
  // The old confirmed archive reference is retained, never requalified as
  // the new namespace's current upload or rewritten by the rename helper.
  assert_eq!(r.upload_revision,base.upload_revision);
  let mut no_sha=base.clone();
  no_sha.fsha.clear();
  // Existing positive same-group/version/stamp identity needs no new SHA.
  let same_stamps_same_group=renamed(String::new(),2,7,12,1);
  let (r,verified)=rebind_rename_baseline(&no_sha,&same_stamps_same_group,&local).unwrap();
  assert!(verified&&matches_base_remote(&r,&same_stamps_same_group));
  assert_eq!(r.upload_revision,base.upload_revision);
  let same_stamps_other_group=renamed(String::new(),2,7,12,2);
  assert!(rebind_rename_baseline(&no_sha,&same_stamps_other_group,&local).is_err());
  let mut invalid_version=base.clone();
  invalid_version.fver=0;
  let invalid_same_stamps=renamed("a".repeat(40),0,7,12,1);
  assert!(rebind_rename_baseline(&invalid_version,&invalid_same_stamps,&local).is_err());
  assert_eq!(no_sha.upload_revision,base.upload_revision);
  assert_eq!(invalid_version.upload_revision,base.upload_revision);
 }
 #[test]
 fn pending_planner_bookkeeping_retains_old_and_new_scope_without_blocking_unrelated(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('old','other/old',1,11,'old',51,2,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('new','other/new',2,22,'new',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('child','other/child',3,77,'child',0,0,'hash',7,NULL,NULL);
    INSERT INTO wps_upload_revision VALUES('path','root/path',4,44,'path',0,0,'hash',7,NULL,NULL);").unwrap();
  let local=Entry{kind:"file".into(),hash:"old-local".into(),size:7,..Entry::default()};
  let old_file=WpsFile{id:51,groupid:1,parentid:11,fname:"old".into(),ftype:"file".into(),fver:2,..WpsFile::default()};
  let mut old=Baseline::from_parts(&local,&old_file,11);
  old.upload_revision=Some(UploadRevision{id:"old-confirmed-reference".into(),hash:"old-local".into(),size:7});
  let new=RemoteNode::from_file("root/new".into(),&WpsFile{id:60,groupid:2,parentid:22,fname:"new".into(),ftype:"folder".into(),..WpsFile::default()},22,false);
  let dir=Baseline::dir(3,77,33,"dir",0,1);
  let unrelated=Baseline::dir(9,77,33,"dir",0,1);
  let remote=BTreeMap::new();
  let before=old.clone();
  let check=|path,base,node,subtree|pending_planner_bookkeeping(&db,path,base,node,&remote,subtree).unwrap();
  assert!(check("root/moved",Some(&old),None,false));
  assert!(check("root/new",None,Some(&new),false));
  assert!(check("root/path",None,None,false));
  assert!(check("root/dir",Some(&dir),None,true));
  assert!(!check("root/dir",Some(&dir),None,false));
  assert!(!check("root/unrelated",Some(&unrelated),None,true));
  assert_eq!(old,before);
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),4);
 }
 #[test]
 fn deferred_pending_directory_topology_skips_only_dependent_descendants(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
    INSERT INTO wps_upload_revision VALUES('pending','root/dir',1,11,'dir',0,0,'hash',7,NULL,NULL);").unwrap();
  let old=Baseline::dir(1,51,11,"dir",12,2);
  let node=|group,id,parent,name:&str|RemoteNode::from_file("root/dir".into(),
   &WpsFile{id,groupid:group,parentid:parent,fname:name.into(),ftype:"folder".into(),fver:3,mtime:13,..WpsFile::default()},parent,false);
  let unchanged=node(1,51,11,"dir");
  let replaced=node(1,52,11,"dir");
  let moved=node(1,51,12,"dir");
  let cross_group=node(2,51,11,"dir");
  let recased=node(1,51,11,"Dir");
  let remote=BTreeMap::new();
  for n in [&replaced,&moved,&cross_group,&recased]{
   assert!(pending_planner_bookkeeping(&db,"root/dir",Some(&old),Some(n),&remote,false).unwrap());
   assert!(deferred_planner_directory_topology(Some(&old),Some(n)));
  }
  assert!(deferred_planner_directory_topology(Some(&old),None));
  assert!(deferred_planner_directory_topology(None,Some(&unchanged)));
  assert!(pending_planner_bookkeeping(&db,"root/dir",Some(&old),Some(&unchanged),&remote,false).unwrap());
  assert!(!deferred_planner_directory_topology(Some(&old),Some(&unchanged)));
  assert!(!deferred_planner_directory_topology(None,None));
  let mut skip=BTreeSet::new();
  if deferred_planner_directory_topology(Some(&old),Some(&replaced)){skip.insert("root/dir".to_owned());}
  assert!(planner_path_skipped(&skip,"root/dir"));
  assert!(planner_path_skipped(&skip,"root/dir/child"));
  assert!(planner_path_skipped(&skip,"root/dir/child/deeper"));
  assert!(!planner_path_skipped(&skip,"root/dirhouse/child"));
  assert!(!planner_path_skipped(&skip,"root/sibling"));
  assert_eq!((old.group_id,old.remote_id,old.parent_id,old.remote_name.as_str()),(1,51,11,"dir"));
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 }
 #[test]
 fn observed_matching_bytes_do_not_turn_pending_into_original_confirmation(){
  let db=Connection::open_in_memory().unwrap();
  db.execute_batch("CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER); INSERT INTO wps_upload_revision VALUES('confirmed','root/file',1,2,'file',0,0,'hash',7,3,4); INSERT INTO wps_upload_revision VALUES('pending','root/file',1,2,'file',3,4,'hash',7,NULL,NULL);").unwrap();
  let lookup=||confirmed_upload_history_id(&db,"root/file",1,2,"file","hash",7,3,5);
  assert!(lookup().is_err());
  let status:(Option<i64>,Option<i64>)=db.query_row("SELECT confirmed_id,confirmed_ver FROM wps_upload_revision WHERE id='pending'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
  assert_eq!(status,(None,None));
  assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_upload_revision",[],|r|r.get::<_,i64>(0)).unwrap(),2);
  // A different item cannot claim this row; genuine confirmed history alone
  // remains available after an ordinary baseline-save interruption.
  assert_eq!(confirmed_upload_history_id(&db,"root/file",1,2,"file","hash",7,99,5).unwrap(),None);
  db.execute("DELETE FROM wps_upload_revision WHERE id='pending'",[]).unwrap();
  assert_eq!(lookup().unwrap().as_deref(),Some("confirmed"));
 }
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[doc(hidden)]
pub enum OwnedSyncFixture<'a> {
    Ordinary,
    OrdinaryNoRapid,
    NamespaceArmFailure,
    NamespaceSettlementFailure,
    RemoteLocalSettlementFailure,
    RemoteDeleteArmFailure,
    RemoteDeleteSettlementFailure,
    Transform(&'a Config),
    LargeTransform(&'a Config),
    Reported,
    ReportedSecond,
}

enum WpsFamilyAdmission {
    Registered(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute),
    Transition(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute),
    #[cfg(debug_assertions)]
    OwnedFixture(Workspace,cloudsync_engine::processor_family_gate::VerifiedProcessorFamily),
}
#[cfg(debug_assertions)]
#[doc(hidden)]
pub struct OwnedWpsFixtureFamily{
    registry:cloudsync_engine::workspaces::Registry,
    owner:PathBuf,
    fresh:std::sync::Mutex<bool>,
    transition:std::sync::Mutex<Option<bool>>,
}
#[cfg(debug_assertions)]
impl OwnedWpsFixtureFamily{
    pub fn new(temp:&tempfile::TempDir)->Result<Self>{
        Ok(Self{registry:cloudsync_engine::workspaces::Registry::owned_fixture(temp)?,
            owner:temp.path().canonicalize()?,fresh:std::sync::Mutex::new(true),transition:std::sync::Mutex::new(None)})
    }
    /// Reopen an already-enrolled owned fixture registry (for example, in the
    /// parent process after a simulated crash/restart of a child process).
    pub fn reopen(temp:&tempfile::TempDir,registry_dir:&Path)->Result<Self>{
        Ok(Self{registry:cloudsync_engine::workspaces::Registry::reopen_owned_fixture(temp,registry_dir)?,
            owner:temp.path().canonicalize()?,fresh:std::sync::Mutex::new(false),transition:std::sync::Mutex::new(None)})
    }
    /// Explicit synthetic fixture mode change, not a fallback on a failed
    /// ordinary reopen. The shared registered owner must already exist.
    pub fn request_cloud_mode_transition(&self,target_cloud:bool)->Result<()>{
        ensure!(!*self.fresh.lock().map_err(|_|anyhow::anyhow!("fixture enrollment mutex poisoned"))?,"fixture must first enroll");
        let mut next=self.transition.lock().map_err(|_|anyhow::anyhow!("fixture transition mutex poisoned"))?;
        ensure!(next.is_none(),"fixture transition already requested");
        *next=Some(target_cloud);Ok(())
    }
    #[doc(hidden)]
    pub fn detach_registered_fixture(&self,temp:&tempfile::TempDir,root:&Path,state:&Path,config:&Config)->Result<()>{
        ensure!(temp.path().canonicalize()?==self.owner&&! *self.fresh.lock().map_err(|_|anyhow::anyhow!("fixture enrollment mutex poisoned"))?,"fixture must hold existing registered authority");
        let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_registered_mode_in(
            self.registry.clone(),"fixture",root,state,"wps",cloudsync_base::processor_family::ProcessorFamily::CloudSync,config)?;
        detach_registered(root,state,config,route)
    }
    fn admission(&self,temp:&tempfile::TempDir,root:&Path,state:&Path,config:&Config)->Result<WpsFamilyAdmission>{
        ensure!(temp.path().canonicalize()?==self.owner,
            "owned WPS fixture root changed");
        for path in [root,state] {
            let existing=path.ancestors().find(|p|p.exists()).context("fixture ancestor missing")?;
            ensure!(existing.canonicalize()?.starts_with(&self.owner),
                "WPS fixture path outside explicit owner");
        }
        let cloud=Options::from_config(config)?.cloud_files;
        let mut fresh=self.fresh.lock().map_err(|_|anyhow::anyhow!("fixture enrollment mutex poisoned"))?;
        if let Some(target)=self.transition.lock().map_err(|_|anyhow::anyhow!("fixture transition mutex poisoned"))?.take(){
            ensure!(!*fresh&&target==cloud,"fixture explicit mode transition differs");
            let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_runtime_transition_in(
                self.registry.clone(),"fixture",root,state,"wps",cloudsync_base::processor_family::ProcessorFamily::CloudSync,config,target)?;
            return Ok(WpsFamilyAdmission::Transition(route))
        }
        let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_in(
            self.registry.clone(),"fixture",root,state,"wps",cloud,
            cloudsync_base::processor_family::ProcessorFamily::CloudSync,config,*fresh)?;
        let (workspace,verified)=route.open(config)?;
        *fresh=false;
        Ok(WpsFamilyAdmission::OwnedFixture(workspace,verified))
    }
}
impl WpsSync {
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn open_test_registered(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,root:&Path,state:&Path,config:&Config)->Result<Self>{
        let admission=family.admission(temp,root,state,config)?;
        Self::open_staged_inner_with_storage(root,state,config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,
            None,None,false,Some(admission))
    }
    pub fn open(root: &Path, state: &Path, config: &Config) -> Result<Self> {
        Self::open_staged(root,state,config,false,cloudsync_engine::pause_hydration::Policy::Allow,None)
    }
    /// Host runtime admission. A route is constructed by the common registry
    /// authority before Workspace creation/open; the same held workspace
    /// enters WPS. Standalone wps365-sdk remains independent of host profiles.
    pub fn open_registered(root:&Path,state:&Path,config:&Config,storage:Option<&Path>,
        route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,reporting:bool,
        policy:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_staged_inner_with_storage(root,state,config,storage,reporting,policy,None,None,false,Some(WpsFamilyAdmission::Registered(route)))
    }
    /// A mode change is a separately typed existing-owner action. It
    /// cannot alter the immutable preprocessing family or enroll an owner.
    pub fn open_registered_cloud_mode_transition(root:&Path,state:&Path,config:&Config,storage:Option<&Path>,
        route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,reporting:bool,
        policy:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_staged_inner_with_storage(root,state,config,storage,reporting,policy,None,None,false,Some(WpsFamilyAdmission::Transition(route)))
    }
    pub fn open_registered_seed_only_ephemeral(root:&Path,state:&Path,config:&Config,scope:SeedOnlyScope,
        route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute)->Result<Self>{
        Self::open_staged_inner_with_storage(root,state,config,None,true,cloudsync_engine::pause_hydration::Policy::Allow,
            Some(scope),None,false,Some(WpsFamilyAdmission::Registered(route)))
    }
    /// Normal desktop CLI startup: publish fixed phases, never provider text.
    pub fn open_reported(root:&Path,state:&Path,config:&Config)->Result<Self>{
        Self::open_staged(root,state,config,true,cloudsync_engine::pause_hydration::Policy::Allow,None)
    }
    pub fn open_reported_with_pause_hydration(root:&Path,state:&Path,config:&Config,policy:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_staged(root,state,config,true,policy,None)
    }
    pub fn open_reported_with_pause_hydration_and_storage(root:&Path,state:&Path,config:&Config,storage:Option<&Path>,policy:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_staged_inner_with_storage(root,state,config,storage,true,policy,None,None,false,None)
    }
    /// Explicit owned ordinary-file, one-pass saved-seed test operation.
    pub fn open_reported_seed_only_ephemeral(root:&Path,state:&Path,config:&Config,scope:SeedOnlyScope)->Result<Self>{
        Self::open_staged(root,state,config,true,cloudsync_engine::pause_hydration::Policy::Allow,Some(scope))
    }
    /// Read-only metadata qualification; no Workspace/index/cache open and no
    /// business data operation. This is not a lock or host qualification.
    pub fn seed_only_metadata_preflight(state:&Path,config:&Config,scope:&SeedOnlyScope)->Result<serde_json::Value>{
        ensure!(cfg!(windows),"saved-seed metadata preflight requires Windows");
        let options=Options::from_config(config)?;
        let (group,parent)=SeedOnlyScope::selection(&options)?;
        let client=WpsClient::from_config_seed_only_ephemeral_with_storage_policy(config,state,&scope.approved_authorities,scope.allow_provider_signed_storage)?;
        ensure!(scope.expected_scope_digest.is_none(),"metadata preflight does not consume a prior scope digest");
        let info=client.authenticate().map_err(|_|anyhow::anyhow!("saved-seed sign-in unavailable"))?;
        let (root,files)=scope.observe(&client,group,parent)?;
        let component=root.display.clone();
        let binding=scope_binding(&info,&options,&[root])?;
        Ok(serde_json::json!({"remote_scope_matched":true,"remote_count":files.len(),"expected_count":if scope.remote.is_some(){1}else{0},
            "scope_digest":scope.digest(&binding,&component)?,"local_component_b64":seed_only_component_wire(&component)?,
            "host_qualified":false,"actual_sync":false}))
    }
    fn open_staged(root:&Path,state:&Path,config:&Config,reporting:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,seed_only_scope:Option<SeedOnlyScope>)->Result<Self>{
        Self::open_staged_inner(root,state,config,reporting,pause_hydration,seed_only_scope,None,false)
    }
    // The integration fixture uses only its own TempDir and retained
    // listener. No user-supplied config, existing profile, or session cache.
    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_loopback_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener)->Result<Self>{
        Self::open_owned_sync_fixture(temp,family,listener,OwnedSyncFixture::Ordinary)
    }
    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_loopback_fixture_at(temp:&tempfile::TempDir,root:&Path,state:&Path,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener)->Result<Self>{
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"folders".into()),("folders".into(),"100:200".into()),
            ("delete_remote".into(),"true".into()),("delete_local".into(),"true".into())]),credentials:BTreeMap::new()};
        let client=WpsClient::from_owned_loopback_fixture(listener)?;
        Self::open_staged_inner_with_storage(root,state,&config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,root,state,&config)?))
    }
    /// Debug owned-loopback regression only: construct the real former
    /// private archive layout for an already observed synthetic pending row.
    /// No arbitrary state path, real account, positive receipt fabrication,
    /// or production upload archive writer is introduced.
    #[cfg(all(windows,debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn fixture_make_legacy_unknown_archive(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,path:&str,data:&[u8])->Result<String>{
        use std::io::Write;
        let mut sync=Self::open_owned_loopback_fixture(temp,family,listener)?;
        sync.w.verify()?;
        ensure!(model::valid_path(path)&&!data.is_empty()&&data.len()<=1024*1024,"legacy fixture source extent invalid");
        let (id,hash,size,group,parent,expected_id,expected_ver):(String,String,u64,i64,i64,i64,i64)=sync.db.query_row(
            "SELECT id,hash,size,group_id,parent_id,expected_id,expected_ver FROM wps_upload_revision
             WHERE path=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL",[path],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
        ensure!(group==100&&parent==200&&expected_id==0&&expected_ver==0&&size==data.len() as u64&&hash==blake3::hash(data).to_hex().as_str()
            &&metadata_only_upload_revision(&sync.db,&id)?,"legacy fixture pending identity differs");
        let local=sync.w.inspect(path,None,true)?;
        ensure!(local.kind=="file"&&local.hash==hash&&local.size==size,"legacy fixture local source differs");
        let attempt_raw:String=sync.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_attempt_v1_{id}")],|r|r.get(0))?;
        let attempt:serde_json::Value=serde_json::from_str(&attempt_raw)?;
        ensure!(attempt.get("receipt")==Some(&serde_json::Value::Null)&&attempt.get("file_key").and_then(|v|v.as_str())==Some(local.file_key.as_str()),
            "legacy fixture must not replace positive observed evidence");
        let r=UploadRevision{id:id.clone(),hash:hash.clone(),size};
        let archive=sync.upload_archive_path(&r)?;
        let f=cloudsync_base::managed_local_security::create_wps_archive_io(&archive)?;
        let native_id=seed_only_source_identity(&f)?.1;
        cloudsync_base::managed_local_security::private_file_locked(&f)?;
        f.writer().write_all(data)?;f.sync_all()?;
        let readback=recovery_logical_exclusive(&f,size)?;
        ensure!(readback==(size,hash.clone())&&seed_only_source_identity(&f)?.1==native_id,"legacy fixture physical archive differs");
        seed_only_held_path_matches(&f,&archive)?;drop(f);
        // A former client had neither this marker nor a shared transfer intent.
        let tx=sync.db.transaction()?;
        ensure!(tx.execute("DELETE FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{id}")])?==1,"fixture metadata marker disappeared");
        ensure!(tx.execute("DELETE FROM wps_meta WHERE key=?1 AND value=?2",params![format!("upload_attempt_v1_{id}"),attempt_raw])?==1,"fixture original attempt marker changed");
        let positive_wire:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",[format!("upload_wire_v2_{id}")],|r|r.get(0))?;
        ensure!(!positive_wire,"fixture unexpected positive wire receipt");
        tx.commit()?;
        let shared=Connection::open(sync.w.state.join("state.db"))?;
        ensure!(shared.execute("DELETE FROM transfer_intent WHERE op=?1",[&id])?==1,"fixture shared transfer intent disappeared");
        Ok(id)
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn owned_sync_paths(temp:&tempfile::TempDir,_cloud:bool)->Result<(PathBuf,PathBuf)>{
        let root=temp.path().join("workspace");
        let state=temp.path().join("state");
        let owner=temp.path().canonicalize()?;
        for dir in [temp.path(),root.as_path(),state.as_path()]{
            let metadata=fs::symlink_metadata(dir)?;
            ensure!(metadata.is_dir()&&!metadata.file_type().is_symlink(),"WPS fixture owned directory unavailable");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                // CFAPI adds a cloud tag to the exact root on registration.
                // Permit only that root when reopening the same owned drive.
                // The fixture container and external index must remain plain.
                ensure!(metadata.file_attributes()&0x400==0 || (_cloud && dir==root.as_path()
                    && root.canonicalize()?==owner.join("workspace") && cloud::owned_root(dir)?),
                    "WPS fixture reparse directory unavailable");
            }
        }
        ensure!(root.canonicalize()?.parent()==Some(owner.as_path())&&state.canonicalize()?.parent()==Some(owner.as_path()),
            "WPS fixture directory outside owned temporary root");
        Ok((root,state))
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_internal_drive_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener)->Result<Self>{
        let root=temp.path().join("workspace");
        fs::create_dir_all(&root)?;
        let state=root.join(model::WORK).join(model::INTERNAL_INDEX);
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"drive".into()),("cloud_files".into(),"true".into())]),credentials:BTreeMap::new()};
        let client=WpsClient::from_owned_loopback_fixture_with_rapid(listener,false)?;
        Self::open_staged_inner_with_storage(&root,&state,&config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,&root,&state,&config)?))
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_selected_folder_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,group:i64,folder:i64)->Result<Self>{
        ensure!(group>0&&folder>0,"invalid selected folder fixture");
        let (root,state)=Self::owned_sync_paths(temp,true)?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"folders".into()),("folders".into(),format!("{group}:{folder}")),
            ("cloud_files".into(),"true".into()),("delete_remote".into(),"false".into()),
            ("delete_local".into(),"false".into())]),credentials:BTreeMap::new()};
        let client=WpsClient::from_owned_loopback_fixture_with_rapid(listener,false)?;
        Self::open_staged_inner_with_storage(&root,&state,&config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,&root,&state,&config)?))
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_drive_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,cloud:bool,policy:&str)->Result<Self>{
        Self::open_owned_drive_inner(temp,family,listener,cloud,policy,false)
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_visual_transfer_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener)->Result<Self>{
        Self::open_owned_drive_inner(temp,family,listener,true,"copy",true)
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    fn open_owned_drive_inner(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,cloud:bool,policy:&str,visual:bool)->Result<Self>{
        ensure!(matches!(policy,"copy"|"local"|"remote"|"latest"),"unknown fixture conflict policy");
        let (root,state)=Self::owned_sync_paths(temp,cloud)?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"drive".into()),("cloud_files".into(),cloud.to_string()),("conflict_policy".into(),policy.into()),
            ("delete_remote".into(),"true".into()),("delete_local".into(),"true".into())]),credentials:BTreeMap::new()};
        let client=if visual{WpsClient::from_owned_visual_transfer_fixture(listener)?}
            else{WpsClient::from_owned_loopback_fixture_with_rapid(listener,false)?};
        Self::open_staged_inner_with_storage(&root,&state,&config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,&root,&state,&config)?))
    }

    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_sync_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,mode:OwnedSyncFixture<'_>)->Result<Self>{
        let (root,state)=Self::owned_sync_paths(temp,false)?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"folders".into()),("folders".into(),"100:200".into()),
            ("delete_remote".into(),"true".into()),("delete_local".into(),"true".into())]),credentials:BTreeMap::new()};
        let reporting=matches!(mode,OwnedSyncFixture::Reported|OwnedSyncFixture::ReportedSecond);
        let namespace_fixture_fault=match &mode{
            OwnedSyncFixture::NamespaceArmFailure=>Some(NamespaceFixtureFault::Arm),
            OwnedSyncFixture::NamespaceSettlementFailure=>Some(NamespaceFixtureFault::Settle),
            OwnedSyncFixture::RemoteLocalSettlementFailure=>Some(NamespaceFixtureFault::RemoteLocalSettle),
            OwnedSyncFixture::RemoteDeleteArmFailure=>Some(NamespaceFixtureFault::RemoteDeleteArm),
            OwnedSyncFixture::RemoteDeleteSettlementFailure=>Some(NamespaceFixtureFault::RemoteDeleteSettle),
            _=>None,
        };
        let client=match mode {
            OwnedSyncFixture::Transform(settings)=>WpsClient::from_owned_transformed_fixture(listener,settings)?,
            OwnedSyncFixture::LargeTransform(settings)=>WpsClient::from_owned_large_transformed_fixture(listener,settings)?,
            OwnedSyncFixture::ReportedSecond=>WpsClient::from_owned_second_fixture(listener)?,
            OwnedSyncFixture::OrdinaryNoRapid=>WpsClient::from_owned_loopback_fixture_with_rapid(listener,false)?,
            _=>WpsClient::from_owned_loopback_fixture(listener)?,
        };
        let mut config=config;
        if reporting {
            for key in ["delete_remote","delete_local","cloud_files"] {config.options.insert(key.into(),"false".into());}
        }
        let mut sync=Self::open_staged_inner_with_storage(&root,&state,&config,None,reporting,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,&root,&state,&config)?))?;
        sync.namespace_fixture_fault=namespace_fixture_fault;
        Ok(sync)
    }
    // Explicit fresh owned-loopback test only. Unlike the historical fixture,
    // this selects one exact observed dedicated folder and disables both
    // deletion directions and Files On-Demand. Normal account entry unchanged.
    #[cfg(all(debug_assertions,feature="owned-wps-loopback-fixture"))]
    #[doc(hidden)]
    pub fn open_owned_fresh_scope_loopback_fixture(temp:&tempfile::TempDir,family:&OwnedWpsFixtureFamily,listener:&std::net::TcpListener,folder:i64,name:&str)->Result<Self>{
        let suffix=name.strip_prefix("CloudSync-Test-").context("WPS fixture dedicated folder name invalid")?;
        ensure!(folder>0&&folder!=200&&suffix.len()==32&&suffix.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),
            "WPS fixture dedicated folder identity invalid");
        let root=temp.path().join("workspace");let state=temp.path().join("state");let owner=temp.path().canonicalize()?;
        for dir in [temp.path(),root.as_path(),state.as_path()]{
            let metadata=fs::symlink_metadata(dir)?;
            ensure!(metadata.is_dir()&&!metadata.file_type().is_symlink(),"WPS fixture owned directory unavailable");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                ensure!(metadata.file_attributes()&0x400==0,"WPS fixture reparse directory unavailable");
            }
        }
        ensure!(root.canonicalize()?.parent()==Some(owner.as_path())&&state.canonicalize()?.parent()==Some(owner.as_path()),
            "WPS fixture directory outside owned temporary root");
        ensure!(fs::read_dir(&root)?.next().is_none()&&fs::read_dir(&state)?.next().is_none(),"WPS fresh fixture workspace already used");
        let client=WpsClient::from_owned_loopback_fixture(listener)?;
        let raw=client.owned_fresh_scope_metadata_raw(folder)?;
        ensure!(raw.get("result").and_then(serde_json::Value::as_str)==Some("ok")&&raw.get("data").is_none(),"WPS fixture folder metadata unavailable");
        let value=if let Some(info)=raw.get("fileinfo"){
            ensure!(info.is_object()&&["id","fileid","groupid","parentid","fname","ftype","deleted"].iter().all(|k|raw.get(*k).is_none()),"WPS fixture folder wrapper ambiguous");info
        }else{&raw};
        let number=|v:&serde_json::Value|v.as_i64().or_else(||v.as_str().and_then(|s|s.parse::<i64>().ok().filter(|n|n.to_string()==s)));
        let id=value.get("id");let fileid=value.get("fileid");
        ensure!((id.is_none()||fileid.is_none())&&id.or(fileid).and_then(number)==Some(folder)&&
            value.get("groupid").and_then(number)==Some(100)&&value.get("parentid").and_then(number)==Some(200)&&
            value.get("fname").and_then(serde_json::Value::as_str)==Some(name)&&value.get("ftype").and_then(serde_json::Value::as_str)==Some("folder")&&
            value.get("deleted").and_then(serde_json::Value::as_bool)==Some(false),"WPS fixture dedicated folder readback mismatch");
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::from([
            ("scope".into(),"folders".into()),("folders".into(),format!("100:{folder}")),
            ("delete_remote".into(),"false".into()),("delete_local".into(),"false".into()),("cloud_files".into(),"false".into())]),credentials:BTreeMap::new()};
        Self::open_staged_inner_with_storage(&root,&state,&config,None,false,cloudsync_engine::pause_hydration::Policy::Allow,None,Some(client),false,Some(family.admission(temp,&root,&state,&config)?))
    }
    fn open_staged_inner(root:&Path,state:&Path,config:&Config,reporting:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,seed_only_scope:Option<SeedOnlyScope>,fixture_client:Option<WpsClient>,original_restore_only:bool)->Result<Self>{
        Self::open_staged_inner_with_storage(root,state,config,None,reporting,pause_hydration,seed_only_scope,fixture_client,original_restore_only,None)
    }
    fn open_staged_inner_with_storage(root:&Path,state:&Path,config:&Config,storage_path:Option<&Path>,reporting:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,seed_only_scope:Option<SeedOnlyScope>,fixture_client:Option<WpsClient>,original_restore_only:bool,route:Option<WpsFamilyAdmission>)->Result<Self>{
        let seed_only_ephemeral=seed_only_scope.is_some();
        ensure!(fixture_client.is_none()||!seed_only_ephemeral,"WPS fixture cannot use saved-seed mode");
        use super::startup::{self,Stage,Code};
        let mut phase=Stage::Options;
        let mut enter=|next:Stage|->Result<()>{phase=next;startup::desktop_stop_checkpoint()?;if reporting{startup::stage(next)}Ok(())};
        let result=(||->Result<Self>{
        enter(Stage::Options)?;
        ensure!(config.backend == "wps", "WPS sync requires backend 'wps'");
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        let route=route.context("WPS workspace requires explicit registered processor-family authority")?;
        let options = Options::from_config(config)?;
        #[cfg(windows)]
        let owner_policy_storage=if !seed_only_ephemeral&&!original_restore_only&&fixture_client.is_none()&&
            matches!(&route,WpsFamilyAdmission::Registered(_)|WpsFamilyAdmission::Transition(_)){
            storage_path.map(Path::to_path_buf)
        }else{None};
        match &route{
            WpsFamilyAdmission::Registered(route)=>route.require_requested(root,state,"wps",options.cloud_files,cloudsync_base::processor_family::ProcessorFamily::CloudSync)?,
            WpsFamilyAdmission::Transition(route)=>{
                ensure!(!seed_only_ephemeral&&!original_restore_only,"special existing-only operation cannot transition cloud mode");
                route.require_requested_transition(root,state,"wps",options.cloud_files,cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
            }
            #[cfg(debug_assertions)]
            WpsFamilyAdmission::OwnedFixture(workspace,verified)=>{
                ensure!(!seed_only_ephemeral&&!original_restore_only&&workspace.root==std::path::absolute(root)?.canonicalize()?
                    &&workspace.state==std::path::absolute(state)?.canonicalize()?,"fixture owner workspace mismatch");
                verified.require_config(config)?;
            }
        }
        // Explicit active mode is presently rejected by the parser before
        // auth. Never manufacture capability from this requested string.
        let explicit_local_recycle_requested=config.options.get("delete_local_mode").is_some_and(|v|v=="recycle");
        let track_original_recovery=match config.options.get("track_original_recovery").map(String::as_str){
            None|Some("false")=>false,Some("true")=>true,_=>bail!("WPS track_original_recovery must be true or false")};
        let restore_returned_original=remote_original_receipt::automatic_restore_option(config.options.get("restore_returned_original").map(String::as_str),track_original_recovery)?;
        ensure!(!track_original_recovery||cfg!(windows)&&!options.cloud_files&&!seed_only_ephemeral,
            "WPS original tracking requires an ordinary Windows workspace");
        #[cfg(not(windows))]
        ensure!(!options.cloud_files, "WPS option cloud_files (Files On-Demand) requires Windows");
        #[cfg(not(windows))]
        ensure!(!seed_only_ephemeral,"saved-seed owner qualification requires Windows");
        if seed_only_ephemeral{
            SeedOnlyScope::selection(&options)?;
            ensure!(root.is_dir()&&state.is_dir(),"saved-seed test requires existing dedicated workspace and state");
        }
        enter(Stage::Workspace)?;
        // Seed and explicit restore must qualify their existing owners before index access.
        if !seed_only_ephemeral&&!original_restore_only{preflight_local_root(root,state)?;}
        #[cfg(windows)]
        let (w,processor_family,seed_only_owner,mode_transition)=if seed_only_ephemeral{
            let (workspace,owner)=Workspace::open_existing_wps_seed_only(root,state)?;
            ensure!(!cloud::owned_root(&workspace.root)?,"saved-seed test cannot use a Cloud Filter root");
            let WpsFamilyAdmission::Registered(route)=route else {bail!("saved-seed requires existing registered route")};
            let (w,family)=route.verify_existing(workspace,config)?;
            (w,family,Some(owner),None)
        }else{
            let (w,family,transition)=match route{
                WpsFamilyAdmission::Registered(route)=>{let (w,v)=route.open(config)?;(w,v,None)},
                WpsFamilyAdmission::Transition(route)=>{let(w,v,t)=route.open_for_runtime_transition(config,options.cloud_files)?;(w,v,Some(t))},
                #[cfg(debug_assertions)]
                WpsFamilyAdmission::OwnedFixture(workspace,verified)=>(workspace,verified,None),
            };
            (w,family,None,transition)
        };
        #[cfg(not(windows))]
        let (w,processor_family)=match route{
            WpsFamilyAdmission::Registered(route)=>route.open(config)?,
            WpsFamilyAdmission::Transition(_)=>bail!("Windows Cloud Files mode transition requires Windows"),
            #[cfg(debug_assertions)]
            WpsFamilyAdmission::OwnedFixture(workspace,verified)=>(workspace,verified),
        };
        processor_family.cloudsync()?;
        processor_family.require_config(config)?;
        if original_restore_only{
            ensure!(!seed_only_ephemeral&&!options.cloud_files&&fixture_client.is_none(),"invalid original restore opening mode");
            let db=w.state.join("wps-sync.db");
            let ro=Connection::open_with_flags(&db,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            ensure!(LocalRecycleShield::load(&ro)?.active()||remote_original_receipt::has_terminal(&ro)?,"existing observed WPS recycle or terminal original receipt unavailable");
            let required:i64=ro.query_row("SELECT COUNT(*) FROM main.sqlite_master WHERE type='table' AND name IN ('wps_meta','wps_base','wps_upload_revision')",[],|r|r.get(0))?;
            ensure!(required==3,"existing WPS index schema incomplete; no restore initialization");
        }
        enter(Stage::SessionConfiguration)?;
        let client = Arc::new(if let Some(client)=fixture_client{
            #[cfg(feature="owned-wps-loopback-fixture")]
            let client=client.with_owned_block_state(&w.state)?;
            client
        }else if seed_only_ephemeral{
            let scope=seed_only_scope.as_ref().expect("checked saved-seed scope");
            WpsClient::from_config_seed_only_ephemeral_with_storage_policy(config,&w.state,&scope.approved_authorities,scope.allow_provider_signed_storage)?
        }else{
            WpsClient::from_config_with_secret_resolver(config,Some(&w.state),|cred_key,env_name|{
                cloudsync_base::storage_transforms::resolve_storage_secret(
                    storage_path,
                    &config.backend,
                    &config.credentials,
                    cred_key,
                    env_name,
                )
            })?
        });
        // Existing owned internal index may already carry Cloud Filter local
        // exclusion tags. Standalone/external paths return None and stay strict.
        if !seed_only_ephemeral {
            if let Some(proof)=cloudsync_engine::workspace_policy_state::owned_state_scope_supplier(&w.state)?{
                client.set_state_journal_local_excluded_proof(proof)?;
            }
        }
        let transforms_active = client.transform_active();
        ensure!(!track_original_recovery||!transforms_active,"WPS first original tracking requires ordinary untransformed content");
        ensure!(!seed_only_ephemeral||!transforms_active,"saved-seed test requires ordinary untransformed bytes");
        enter(Stage::SignIn)?;
        #[cfg(debug_assertions)]
        let info = if probe_pair::active() {
            ensure!(!client.transform_active() && options.cloud_files == probe_pair::placeholder_pass() && !cloud::owned_root(&w.root)?, "probe workspace");
            let info = client.login_info()?;
            if probe_pair::large_pass() {
                ensure!(info.userid > 0 && info.companyid >= 0 && (!info.is_company_account || info.companyid > 0), "probe account");
            }
            info
        } else { client.authenticate_for_bound_sync().context("sign in to WPS")? };
        #[cfg(not(debug_assertions))]
        let info = client.authenticate_for_bound_sync().context("sign in to WPS")?;
        let mut roots=if let Some(scope)=seed_only_scope.as_ref(){
            enter(Stage::Scope)?;
            let (group,parent)=SeedOnlyScope::selection(&options)?;
            let (root,_)=scope.observe(&client,group,parent)?;
            vec![root]
        }else{
            enter(Stage::Spaces)?;
            let spaces=client.list_spaces().context("list WPS spaces")?;
            enter(Stage::Scope)?;
            resolve_roots(config,&options,&spaces,&client)?
        };
        if reporting&&roots.is_empty(){return Err(startup::explicit(Stage::Scope,Code::ScopeUnavailable))}
        ensure!(!roots.is_empty(), "no WPS spaces or folders are available for this account");
        if reporting&&roots.iter().any(|r|r.display.eq_ignore_ascii_case(model::WORK)){return Err(startup::explicit(Stage::Scope,Code::ReservedRoot))}
        ensure!(roots.iter().all(|r|!r.display.eq_ignore_ascii_case(model::WORK)),
            "a selected WPS root uses the reserved local metadata name .cloudsync-work; remote object has not been changed");
        // Preserve the established display mapping, but qualify its final
        // namespace before index writes or any local/provider projection.
        prepare_active_root_displays(&mut roots)?;
        // Stable identity binding: account + numeric selected roots. Display
        // names and cookies are deliberately excluded.
        enter(Stage::Binding)?;
        let binding = scope_binding(&info, &options, &roots)?;
        if let Some(scope)=seed_only_scope.as_ref(){
            let component=&roots.first().context("saved-seed selected root unavailable")?.display;
            ensure!(scope.expected_scope_digest.as_deref()==Some(scope.digest(&binding,component)?.as_str()),
                "saved-seed metadata or exact local mapping scope digest changed or absent");
        }
        enter(Stage::Index)?;
        #[cfg(windows)]
        let original_tracking_db_prelease=if track_original_recovery{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
            let p=w.state.join("wps-sync.db");
            match fs::symlink_metadata(&p){
                Ok(_)=>{cloudsync_base::managed_local_security::ordinary(&p,false)?;
                    let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
                    let identity=seed_only_source_identity(&f)?;seed_only_held_path_matches(&f,&p)?;Some((f,identity))},
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,
                Err(e)=>return Err(e.into()),
            }
        }else{None};
        let mut db=if original_restore_only{
            let d=Connection::open_with_flags(w.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).context("open WPS sync state")?;
            let _=cloudsync_base::db_recovery::apply_standard_pragmas(&d,true);
            d
        }else{
            let db_path=w.state.join("wps-sync.db");
            let recovered=cloudsync_base::db_recovery::open_or_recover_sqlite(
                &db_path,
                &w.state,
                "wps",
                true,
                ||index_rebuild_safety(&w,||client.durable_block_evidence_for_rebuild(&w.state)),
            ).context("open WPS sync state")?;
            recovered.conn
        };
        ensure!(!original_restore_only||LocalRecycleShield::load(&db)?.active()||remote_original_receipt::has_terminal(&db)?,"existing WPS original restore index changed before open");
        super::local_replace_guard::require_sync_clear(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;",
        )?;
        let tx=db.transaction()?;
        remote_namespace::require_clear_or_folder(&tx)?;
        let _pending_delete = remote_delete::Intent::load(&tx)?;
        let previous: Option<String> = tx.query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0)).optional()?;
        if let Some(previous) = previous {
            if reporting&&previous!=binding{return Err(startup::explicit(Stage::Binding,Code::StateBindingMismatch))}
            ensure!(previous == binding, "WPS sync state belongs to a different account or folder selection; use a new index directory or the original selection");
        } else {
            ensure!(!original_restore_only,"original restore requires existing authenticated binding");
            let recycle_table_exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE lower(name) IN ('wps_local_recycle_intent_v1','wps_local_restore_verified_v1'))",[],|r|r.get(0))?;
            ensure!(!recycle_table_exists,"WPS recycle journal lacks original authenticated binding; refusing to initialize it");
            tx.execute("INSERT INTO wps_meta VALUES('binding',?1)", [&binding])?;
        }
        let record_root=check_local_root(&tx,&w.root,w.root_identity())?;
        let startup_recycle_active=LocalRecycleShield::load(&tx)?.active();
        let startup_original_deleted=remote_original_receipt::has_deleted(&tx)?;
        let startup_original_receipts=remote_original_receipt::has_receipts(&tx)?;
        ensure!(!startup_original_receipts||!options.cloud_files&&!transforms_active&&!seed_only_ephemeral,"existing WPS original receipts require original ordinary workspace");
        ensure!(!original_restore_only||startup_recycle_active||remote_original_receipt::has_terminal(&tx)?,"existing observed WPS original journal changed");
        // The ordinary scoped planner is reached later. An options change
        // must not connect/hydrate/revert/unregister an existing Cloud Filter
        // root before pending original-object recovery is qualified.
        if startup_recycle_active||startup_original_deleted||startup_original_receipts||track_original_recovery{
            let owned=cloud::owned_root(&w.root)?;
            ensure!(!seed_only_ephemeral&&ordinary_recycle_startup_allowed(true,options.cloud_files,owned),
                "WPS local recycle journal requires ordinary non-placeholder startup; retained");
        }
        // Dynamic transparent preprocessors: users may toggle compression,
        // encryption, and per-path rules at any time. Existing rows retain
        // their recorded `stored_codec` (or auto-detect on read). Only reject
        // replacing an active encryption key when encrypted rows already exist.
        enter(Stage::Transforms)?;
        let transform_fingerprint = client.transform_fingerprint().unwrap_or_else(|| "off".to_owned());
        let crypt_key_fp = client.crypt_key_fingerprint();
        let previous_transform: Option<String> = tx.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'", [], |r| r.get(0)).optional()?;
        let previous_key_fp: Option<String> = tx.query_row("SELECT value FROM wps_meta WHERE key='crypt_key_fingerprint_v1'", [], |r| r.get(0)).optional()?;
        if key_change_refused(&tx, previous_key_fp.as_deref(), crypt_key_fp.as_deref())? {
            if reporting { return Err(startup::explicit(Stage::Transforms, Code::TransformMismatch).context(KEY_CHANGE_REFUSED)); }
            bail!(KEY_CHANGE_REFUSED);
        }
        let stamp_existing_codecs = |tx: &rusqlite::Transaction<'_>, default_tag: &str| -> Result<()> {
            let mut updates: Vec<(String, String)> = Vec::new();
            {
                let mut q = tx.prepare("SELECT path, data FROM wps_base")?;
                let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                for row in rows {
                    let (p, data) = row?;
                    if let Ok(mut b) = serde_json::from_str::<Baseline>(&data) {
                        if b.kind == "file" && b.stored_codec.is_none() {
                            b.stored_codec = Some(default_tag.to_owned());
                            updates.push((p, serde_json::to_string(&b)?));
                        }
                    }
                }
            }
            if !updates.is_empty() {
                let mut upd = tx.prepare("UPDATE wps_base SET data=?2 WHERE path=?1")?;
                for (p, data) in updates {
                    upd.execute(rusqlite::params![p, data])?;
                }
            }
            Ok(())
        };
        if let Some(previous) = previous_transform {
            if previous != transform_fingerprint {
                let default_tag = if previous == "off" { "plain" } else { "auto" };
                stamp_existing_codecs(&tx, default_tag)?;
                tx.execute(
                    "INSERT INTO wps_meta VALUES('transform_fingerprint',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [&transform_fingerprint],
                )?;
            }
        } else {
            ensure!(!original_restore_only,"original restore requires existing transform binding");
            let history_present=missing_transform_fingerprint_has_history(&tx)?||startup_recycle_active;
            if reporting&&history_present&&transform_fingerprint!="off"{return Err(startup::explicit(Stage::Transforms,Code::TransformMismatch))}
            stamp_existing_codecs(&tx, "plain")?;
            tx.execute("INSERT INTO wps_meta VALUES('transform_fingerprint',?1)", [&transform_fingerprint])?;
        }
        if let Some(ref key_fp) = crypt_key_fp {
            if previous_key_fp.as_deref() != Some(key_fp.as_str()) {
                tx.execute(
                    "INSERT INTO wps_meta VALUES('crypt_key_fingerprint_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [key_fp],
                )?;
            }
        }
        enter(Stage::Index)?;
        // Bind editor decisions to the same disambiguated names used by the scanner.
        if seed_only_scope.is_none() && !original_restore_only {
            let display_roots: Vec<_> = roots.iter().map(|r| &r.display).collect();
            tx.execute("INSERT INTO wps_meta VALUES('display_roots_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE value!=excluded.value",
                [serde_json::to_string(&display_roots)?])?;
        }
        // Every mode here can publish a baseline, including original restore.
        if record_root{
            let local=LocalRootBinding{identity:w.root_identity().to_owned(),path:w.root.to_string_lossy().into_owned()};
            ensure!(tx.execute("INSERT INTO wps_meta VALUES('local_root_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [serde_json::to_string(&local)?])?==1,"cannot record WPS local root binding");
        }
        w.verify()?;
        tx.commit()?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),confirmed_id INTEGER,confirmed_ver INTEGER); CREATE INDEX IF NOT EXISTS wps_upload_revision_pending ON wps_upload_revision(path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) WHERE confirmed_id IS NULL; CREATE INDEX IF NOT EXISTS wps_upload_revision_unconfirmed ON wps_upload_revision(path,group_id,parent_id,remote_name,expected_id,id) WHERE confirmed_id IS NULL OR confirmed_ver IS NULL OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer' OR confirmed_id<=0 OR confirmed_ver<=0; CREATE INDEX IF NOT EXISTS wps_upload_revision_adopt ON wps_upload_revision(path,group_id,parent_id,remote_name,hash,size,confirmed_ver DESC,id);")?;
        db.execute_batch(replaced_versions::SCHEMA)?;
        let baseline=load_baseline_rows(&mut db,&w.state,&binding,crypt_key_fp.clone().or_else(||previous_key_fp.clone()))?;
        enter(Stage::CloudProvider)?;
        let mut provider = None;
        if options.cloud_files && transforms_active {
            eprintln!("WPS transparent transforms are enabled; keeping Files On-Demand active for plain files while transformed files stay resident locally");
        }
        if seed_only_ephemeral{
            ensure!(!cloud::owned_root(&w.root)?,"saved-seed test cannot use a Cloud Filter root");
        }else if options.cloud_files {
            let initial=cloudsync_engine::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
            match WpsCloud::start_with_pause_hydration_and_state(&w.root,client.clone(),initial,Some(w.state.clone())) {
                Ok(connected) => provider = Some(connected),
                Err(error) => {
                    if cloud::owned_root(&w.root)? {
                        return Err(error).context("WPS Files On-Demand is enabled but the existing Cloud Filter root could not be connected");
                    }
                    // The configuration may be shared with a machine that has
                    // no Cloud Filter. Match the UI promise: keep synchronizing
                    // normally and download files unless placeholders are live.
                    if reporting{startup::warning(Stage::CloudProvider,Code::CloudProviderUnavailable)}
                    cloudsync_base::sync_protocol::emit_provider_notice(
                        "cloudsync",
                        "shell-icons-health-v1",
                        &serde_json::json!({
                            "state": "provider_disconnected",
                            "reason": "cloud_provider_unavailable",
                            "hresult": ""
                        }),
                    );
                    eprintln!("WPS Files On-Demand unavailable; downloading files normally");
                }
            }
        } else if cloud::owned_root(&w.root)? {
            // A previous WPS Files-On-Demand (or other CloudSync cloud) run
            // left this root registered. With the option off, restore ordinary
            // local files so later reads do not depend on a provider callback.
            let initial=cloudsync_engine::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
            let mut connected = WpsCloud::start_with_pause_hydration_and_state(&w.root,client.clone(),initial,Some(w.state.clone())).context("connect WPS Files On-Demand to restore existing online-only files")?;
            if reporting { cloudsync_base::sync_protocol::connection_checkpoint("restore"); }
            let hydrated = cloud::hydrate_tree(&w.root);
            let disconnected = connected.disconnect();
            drop(connected);
            if initial{hydrated.context("Could not download files while pause hydration is rejected; resume syncing before disabling WPS Files On-Demand")?;}else{hydrated.context("download online-only files before disabling WPS Files On-Demand")?;}
            disconnected.context("disconnect WPS Cloud Filter provider")?;
            cloud::revert_tree(&w.root, false)?;
            cloud::ensure_plain_tree(&w.root)?;
            cloud::unregister(&w.root)?;
        }
        #[cfg(windows)]
        if let Some(transition)=mode_transition{
            // No promotion of an unavailable-provider fallback. The shared
            // commit independently checks the exact same owner and either the
            // current Cloud Filter root or a genuinely plain tree.
            ensure!(!options.cloud_files||provider.is_some(),"requested Cloud Files transition unavailable; prior registration retained");
            transition.commit(&w,&processor_family,config)?;
        }
        // Newly registered CFAPI root can become local-excluded only after
        // provider startup. Refresh the exact owner proof before first upload.
        if !seed_only_ephemeral&&provider.is_some(){
            if let Some(proof)=cloudsync_engine::workspace_policy_state::owned_state_scope_supplier(&w.state)?{
                client.set_state_journal_local_excluded_proof(proof)?;
            }
        }
        if seed_only_scope.is_none(){
            if reporting { cloudsync_base::sync_protocol::connection_checkpoint("capabilities"); }
            use cloudsync_base::transfer::{Capabilities,Method};
            client.set_transfer_schedule(cloudsync_base::transfer::threads_for);
            Capabilities{files:true,upload:Method::NewParts,
                download:if client.transform_active(){Method::Stream}else{Method::VerifiedRanges}}.publish();
        }
        let reloader = cloudsync_base::storage_transforms::TransformReloader::new(w.state.clone(), None);
        let discovered_codecs = cloudsync_base::storage_transforms::DiscoveredCodecs::load(&w.state);
        let mut out=Self { w, processor_family, family_config:config.clone(), db, client, options, explicit_local_recycle_requested, track_original_recovery, restore_returned_original,
            #[cfg(windows)] owner_policy_storage,
            extension_rules: cloudsync_base::extension_rules::worker().clone(),
            reloader,
            badges: cloudsync_base::storage_transforms::ExplorerBadgeCache::default(),
            badges_dirty: true,
            empty_file_guard: cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new(),
            active_reconcile_paths: BTreeSet::new(),
            active_reconcile_jobs: Vec::new(),
            discovered_codecs,
            header_probes_left: 8,
            wire_names: Default::default(),
            file_parallelism: cloudsync_base::transfer::limits().files,
            announced_serial_parts: false,
            #[cfg(windows)] automatic_readbacks:BTreeSet::new(), #[cfg(windows)] startup_refresh:None, #[cfg(windows)] issue_tree:None, #[cfg(all(windows,debug_assertions,feature="owned-wps-recycle-fixture"))] local_recycle_capability:None, #[cfg(windows)] original_restore_lease:None, #[cfg(windows)] original_tracking_lease:None, roots, baseline, pending_replaced_paths:std::cell::RefCell::new(BTreeSet::new()), provider, pin_errors_active: false, pending_audit: cloud::PendingAuditScheduler::new(), pause_hydration, #[cfg(windows)] seed_only_owner, seed_only_scope, seed_only_pass_started:false, seed_only_diag_phase:SeedOnlyDiagnosticPhase::Admission,seed_only_diag_revision:SeedOnlyRevisionObservation::NotObserved,seed_only_download_witness:None,seed_only_download_held:None,seed_only_upload_original:None,#[cfg(feature="owned-wps-loopback-fixture")] namespace_fixture_fault:None };
        #[cfg(windows)]
        if track_original_recovery||startup_original_receipts{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
            let p=out.w.state.join("wps-sync.db");cloudsync_base::managed_local_security::ordinary(&p,false)?;
            let (file,identity)=if let Some(preheld)=original_tracking_db_prelease{preheld}else{
                let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
                let identity=seed_only_source_identity(&file)?;(file,identity)
            };
            out.original_tracking_lease=Some(recycle_restore::OriginalRestoreLease::retain(&out,file,identity)?);
        }
        if !seed_only_ephemeral{
            out.restore_shared_upload_projections()?;
            if let Err(e)=out.retire_settled_upload_witnesses(){eprintln!("WPS metadata witnesses retained: {e:#}");}
        }
        Ok(out)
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
        delete_baseline_tree_exact(&self.db,path)
    }

    /// Files with server-converted download content (ProcessOn `.pof`) may not
    /// have a local length equal to the listing's `fsize`, so they are always
    /// downloaded normally. Everything else regular can be an online placeholder.
    fn placeholder_eligible(path: &str) -> bool {
        !path.to_ascii_lowercase().ends_with(".pof")
    }

    /// Whether the effective preprocessor policy actually transforms `path`
    /// (compression-only rules skip high-entropy extensions like `.pdf`).
    fn path_effective_transformed(&self, path: &str) -> bool {
        self.client
            .resolve_transform_for_path(path)
            .map(|eff| {
                eff.encrypt
                    || (eff.compress != wps365_sdk::transform::CompressModeV2::Off
                        && !wps365_sdk::transform::is_high_entropy_extension(path))
            })
            .unwrap_or(true)
    }

    /// Whether a file path uses a transparent transform (either configured
    /// by current rules or already stored non-plain according to the baseline).
    fn path_is_transformed(&self, path: &str) -> bool {
        if self.baseline.get(path).and_then(|b| b.stored_codec.as_deref()).is_some_and(|c| c != "plain") {
            return true;
        }
        if self.discovered_codecs.contains_key(&path.replace('\\', "/").to_lowercase()) {
            return true;
        }
        self.path_effective_transformed(path)
    }

    /// Build the placeholder identity for a remote file if this version is a
    /// regular, non-converted, non-transformed file that fits in a Cloud Filter identity.
    fn placeholder_identity(&self, path: &str, node: &RemoteNode) -> Option<WpsIdentity> {
        if self.path_is_transformed(path) || node.kind != "file" || !Self::placeholder_eligible(path) {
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
    /// not excluded and without reserved dot/internal segments may participate
    /// in sync. Ordinary user dotfiles such as `.config` and `.jpg` are synced.
    fn is_synced_path(&self, rules: &Rules, name: &str) -> bool {
        let under_root = self.roots.iter().any(|root| name == root.display || name.starts_with(&format!("{}/", root.display)));
        under_root && !rules.excludes(name) && !model::has_reserved_dot_segment(name)
    }

    fn prune_unsynced_baseline(&mut self, rules: &Rules,recycle:&LocalRecycleShield) -> Result<()> {
        let stale: Vec<String> = self.baseline.keys().filter(|path| !recycle.retain_baseline(path)&&!self.is_synced_path(rules, path)).cloned().collect();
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

    fn seed_only_snapshot(&self)->Result<BTreeMap<String,RemoteNode>>{
        let scope=self.seed_only_scope.as_ref().context("saved-seed scope unavailable")?;
        let root=self.roots.first().context("saved-seed selected root unavailable")?;
        let (observed,files)=scope.observe(&self.client,root.group_id,root.folder_id)?;
        ensure!(observed.display==root.display,"saved-seed selected root changed");
        let path=format!("{}/{}",root.display,scope.name);
        let mut nodes=BTreeMap::new();
        let virtual_file=WpsFile{id:root.folder_id,groupid:root.group_id,parentid:-1,fname:root.display.clone(),ftype:"folder".into(),..WpsFile::default()};
        nodes.insert(root.display.clone(),RemoteNode::from_file(root.display.clone(),&virtual_file,-1,true));
        for f in files{nodes.insert(path.clone(),RemoteNode::from_file(path.clone(),&f,root.folder_id,false));}
        Ok(nodes)
    }
    fn seed_only_local_admission(&self)->Result<()>{
        let scope=self.seed_only_scope.as_ref().context("saved-seed scope unavailable")?;
        let root=self.roots.first().context("saved-seed root unavailable")?;
        let expected=format!("{}/{}",root.display,scope.name);
        for (path,base) in &self.baseline{
            ensure!((path==&root.display&&base.kind=="dir")||(path==&expected&&base.kind=="file"&&
                scope.remote==Some((base.remote_id,base.fver))&&base.group_id==root.group_id&&base.parent_id==root.folder_id&&base.remote_name==scope.name),
                "saved-seed test has existing unrelated baseline");
        }
        let mut local_present=false;let mut selected_present=false;
        for row in fs::read_dir(&self.w.root)?{
            let row=row?;let name=row.file_name();
            if name==std::ffi::OsStr::new(model::WORK){continue}
            ensure!(!selected_present&&name==std::ffi::OsStr::new(&root.display),
                "saved-seed workspace contains an unexpected or aliased local entry");
            selected_present=true;
            let meta=fs::symlink_metadata(row.path())?;
            ensure!(meta.is_dir()&&!meta.file_type().is_symlink(),"saved-seed selected local root is not ordinary");
            #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(meta.file_attributes()&0x400==0,"saved-seed selected local root is reparse");}
            for item in fs::read_dir(row.path())?{
                let item=item?;ensure!(!local_present&&item.file_name()==std::ffi::OsStr::new(&scope.name),"saved-seed local folder contains unexpected entry");
                let meta=fs::symlink_metadata(item.path())?;
                ensure!(meta.is_file()&&!meta.file_type().is_symlink(),"saved-seed local item is not ordinary");
                #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(meta.file_attributes()&0x400==0,"saved-seed local item is reparse");}
                local_present=true;
            }
        }
        ensure!(selected_present,"saved-seed selected local directory must already exist; no implicit creation");
        if scope.remote.is_some(){
            ensure!(!local_present,"saved-seed download requires an absent local synthetic destination");
            let base=self.baseline.get(&expected).context("saved-seed download requires its verified prior upload baseline")?;
            ensure!(cloudsync_base::ordinary_file::valid_digest(&base.hash),"saved-seed prior upload digest unavailable");
            let revision=base.upload_revision.as_ref().context("saved-seed confirmed prior upload revision unavailable")?;
            ensure!(revision.hash==base.hash&&revision.size==base.size,"saved-seed prior upload revision bytes changed");
            let exact:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2 AND
                group_id=?3 AND parent_id=?4 AND remote_name=?5 AND expected_id=0 AND expected_ver=0 AND
                hash=?6 AND size=?7 AND confirmed_id=?8 AND confirmed_ver=?9)",
                params![revision.id,expected,root.group_id,root.folder_id,scope.name,revision.hash,revision.size,base.remote_id,base.fver],|r|r.get(0))?;
            ensure!(exact,"saved-seed confirmed prior upload identity unavailable");
            if metadata_only_upload_revision(&self.db,&revision.id)?{
                let raw:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{}",revision.id)],|r|r.get(0))?;
                let src:transfer_intent::Source=serde_json::from_str(&raw)?;
                src.validate_schema()?;
                ensure!(src.revision==*revision&&src.path==expected&&src.group_id==root.group_id&&src.parent_id==root.folder_id&&src.remote_name==scope.name,
                    "saved-seed metadata-only prior upload witness mismatch");
            }else{
                self.read_upload_revision(revision,&mut std::io::sink())?;
            }
        }else{
            ensure!(local_present,"saved-seed initial upload requires the authorized synthetic local file");
            let prior:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE path=?1 AND group_id=?2 AND parent_id=?3 AND remote_name=?4)",
                params![expected,root.group_id,root.folder_id,scope.name],|r|r.get(0))?;
            ensure!(!prior,"saved-seed initial upload has an existing revision; no retry or adoption");
        }
        Ok(())
    }
    fn reserve_wire_name(&mut self, group:i64, parent:i64, name:&str, source:Option<i64>) -> Result<()> {
        use std::collections::hash_map::Entry;
        match self.wire_names.entry((group, parent, name.to_lowercase())) {
            Entry::Vacant(slot) => { slot.insert(0); }
            Entry::Occupied(slot) => {
                ensure!(*slot.get() > 0 && Some(*slot.get()) == source,
                    "WPS extension rule target already exists");
            }
        }
        Ok(())
    }

    fn remote_snapshot(&mut self, rules: &Rules, filtered: &mut BTreeSet<String>) -> Result<BTreeMap<String, RemoteNode>> {
        let mut nodes = BTreeMap::new();
        let mut names = std::collections::HashMap::new();
        let prior_leaves = PriorLeaves::new();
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
            self.walk_remote(&root.display, root.group_id, root.folder_id, 1, rules, &mut nodes, filtered, &mut names, &prior_leaves)?;
        }
        self.wire_names = names;
        Ok(nodes)
    }

    pub fn set_extension_rules(&mut self, rules: cloudsync_base::extension_rules::SuffixRules) -> Result<()> {
        ensure!(self.seed_only_scope.is_none(), "extension rules are unavailable for a saved-seed transfer");
        self.extension_rules = rules;
        Ok(())
    }

    pub fn set_storage_config_path(&mut self, path: PathBuf) {
        self.reloader.set_storage_path(path);
    }

    pub fn reload_transforms_if_changed(&mut self) -> Result<bool> {
        if self.seed_only_scope.is_some() {
            return Ok(false);
        }
        let Some(prepared) = self.reloader.prepare_reload()? else {
            return Ok(false);
        };
        let cfg = &prepared.config;
        self.processor_family.require_config(cfg)?;
        self.processor_family.cloudsync()?;
        // Connection policy is an admission setting, not a transform edit.
        // Keep the pending marker and hold future network work if an external
        // change invalidates this live connection. Reconnect creates the new
        // policy-bound client (the normal settings UI already disconnects).
        self.client.require_connection_security_config(cfg)?;
        let storage_path = self.reloader.storage_path().map(Path::to_path_buf);
        let credentials = cfg.credentials.clone();
        let backend = cfg.backend.clone();
        // Safety guard: refuse replacing the encryption key while encrypted
        // files already exist in the workspace baseline.
        let new_key_fp = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            storage_path.as_deref(),
            &backend,
            &cfg.options,
            &credentials,
        )?
        .and_then(|tx| tx.crypt_key_fingerprint());
        let saved_key_fp: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM wps_meta WHERE key='crypt_key_fingerprint_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .or_else(|| {
                self.db
                    .query_row(
                        "SELECT value FROM wps_meta WHERE key='crypt_key_fingerprint'",
                        [],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
            });
        if let Some(old_fp) = saved_key_fp.as_deref().filter(|s| !s.is_empty()) {
            // Dropped rows are not in the loaded baseline.
            let has_encrypted = || -> Result<bool> {
                Ok(self.baseline.values().any(Baseline::may_be_encrypted) || dropped_undecodable_rows(&self.db)?)
            };
            if new_key_fp.as_deref() != Some(old_fp) && has_encrypted()? {
                bail!(KEY_CHANGE_REFUSED);
            }
        }
        let changed = self.client.reload_transform_policy_with_resolver(cfg, |cred_key, env_name| {
            cloudsync_base::storage_transforms::resolve_storage_secret(
                storage_path.as_deref(),
                &backend,
                &credentials,
                cred_key,
                env_name,
            )
        })?;
        if changed {
            self.badges.clear();
            self.badges_dirty = true;
            if let Some(fp) = new_key_fp.as_deref() {
                let _ = self.db.execute(
                    "INSERT INTO wps_meta(key,value) VALUES('crypt_key_fingerprint_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [fp],
                );
            }
            use cloudsync_base::transfer::{Capabilities, Method};
            Capabilities {
                files: true,
                upload: if self.announced_serial_parts { Method::PartContention } else { Method::NewParts },
                download: if self.client.transform_active() { Method::Stream } else { Method::VerifiedRanges },
            }
            .publish();
            eprintln!("WPS transparent preprocessor policy hot-reloaded.");
        }
        self.reloader.confirm_reload(prepared);
        Ok(changed)
    }

    fn load_due_reconcile_paths(&mut self, rules: &Rules) {
        self.active_reconcile_paths.clear();
        self.active_reconcile_jobs.clear();
        if self.seed_only_scope.is_some() {
            return;
        }
        let Ok(jobs) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::due_jobs(&self.w.state) else {
            return;
        };
        if jobs.is_empty() {
            return;
        }
        for (path, base) in &self.baseline {
            if base.kind != "file" || !self.is_synced_path(rules, path) {
                continue;
            }
            if !jobs.iter().any(|j| cloudsync_base::storage_transforms::job_matches_file(j, path)) {
                continue;
            }
            let Ok(desired) = self.client.codec_tag_for_path(path) else {
                continue;
            };
            if cloudsync_base::storage_transforms::codec_mismatch(base.stored_codec.as_deref(), desired) {
                self.active_reconcile_paths.insert(path.clone());
            }
        }
        self.active_reconcile_jobs = jobs;
    }

    #[cfg(windows)]
    fn publish_preprocessor_badges(&mut self, rules: &Rules, local: &Entries) {
        if !self.badges_dirty {
            return;
        }
        if !cloud::owned_root(&self.w.root).unwrap_or(false) {
            return;
        }
        let policy = self.client.transform_policy();
        let dir_mask = |rel: &str| -> u32 {
            if let Some(p) = &policy {
                p.resolve_directory(rel)
                    .map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false))
                    .unwrap_or(0)
            } else {
                self.client
                    .resolve_transform_for_path(rel)
                    .map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false))
                    .unwrap_or(0)
            }
        };
        for root in &self.roots {
            if !self.is_synced_path(rules, &root.display) {
                continue;
            }
            if let Ok(path) = self.w.path(&root.display) {
                if path.is_dir() {
                    self.badges.update(&path, dir_mask(&root.display));
                }
            }
        }
        for (name, base) in &self.baseline {
            if !local.contains_key(name) {
                continue;
            }
            if !self.is_synced_path(rules, name) {
                if let Ok(path) = self.w.path(name) {
                    self.badges.update(&path, 0);
                }
                continue;
            }
            if let Ok(path) = self.w.path(name) {
                let mask = if base.kind == "dir" {
                    dir_mask(name)
                } else {
                    cloudsync_base::storage_transforms::mask_from_codec_for_path(
                        name,
                        base.stored_codec.as_deref(),
                        false,
                        false,
                        false,
                    )
                };
                self.badges.update(&path, mask);
            }
        }
        for (name, entry) in local {
            if entry.kind != "dir" || self.baseline.contains_key(name) || !self.is_synced_path(rules, name) {
                continue;
            }
            if let Ok(path) = self.w.path(name) {
                if path.is_dir() {
                    self.badges.update(&path, dir_mask(name));
                }
            }
        }
        self.badges_dirty = false;
    }

    #[cfg(windows)]
    fn settle_verified_directories(
        &self,
        rules: &Rules,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        report: &mut PassReport,
    ) {
        let Some(provider) = self.provider.as_ref().filter(|_| cloud::owned_root(&self.w.root).unwrap_or(false)) else {
            return;
        };
        for path in report.conflicts.keys().cloned().collect::<Vec<_>>() {
            report.protect_ancestors(&path);
        }
        for path in report.blocking_paths.iter().chain(report.retry_paths.iter()).cloned().collect::<Vec<_>>() {
            report.protect_ancestors(&path);
        }
        let mut mark_dir_error_logged = false;
        for (name, base) in self.baseline.iter().rev() {
            if base.kind != "dir"
                || base.local_file_key.is_empty()
                || !self.is_synced_path(rules, name)
                || report.unsettled_ancestors.contains(name)
                || !remote.get(name).is_some_and(|node| matches_base_remote(base, node))
                || !local.get(name).is_some_and(|entry| entry.kind == "dir" && entry.file_key == base.local_file_key)
            {
                continue;
            }
            if let Ok(path) = self.w.path(name) {
                if let Err(error) = provider.directories.settle(name, &path, &base.local_file_key) {
                    if !mark_dir_error_logged {
                        eprintln!("WPS synced directory in-sync state update deferred: {error:#}");
                        mark_dir_error_logged = true;
                    }
                }
            }
        }
        for root in &self.roots {
            if report.unsettled_ancestors.contains(&root.display) || !self.is_synced_path(rules, &root.display) {
                continue;
            }
            if let Ok(path) = self.w.path(&root.display) {
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        let key = model::file_key(&path, &meta);
                        if !key.is_empty() {
                            if let Err(error) = provider.directories.settle(&root.display, &path, &key) {
                                if !mark_dir_error_logged {
                                    eprintln!("WPS root directory in-sync state update deferred: {error:#}");
                                    mark_dir_error_logged = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn stored_file_name(&self, leaf:&str) -> Result<String> {
        let name=self.extension_rules.stored(leaf, cloudsync_base::processor_policy::NameMode::Plain)?;
        if name!=leaf {
            ensure!(safe_segment(leaf,1)==leaf, "WPS mapped name cannot round-trip");
        }
        Ok(name.into_owned())
    }

    fn walk_remote<'a>(&'a self, prefix: &str, group_id: i64, parent_id: i64, depth: usize, rules: &Rules, out: &mut BTreeMap<String, RemoteNode>, filtered: &mut BTreeSet<String>, names: &mut std::collections::HashMap<(i64, i64, String), i64>, prior_leaves: &PriorLeaves<'a>) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "WPS directory nesting exceeds {MAX_DEPTH} levels below {prefix}");
        let mut children = self.client.list_children(group_id, parent_id)?;
        children.sort_by(|a, b| a.fname.to_lowercase().cmp(&b.fname.to_lowercase()).then(a.id.cmp(&b.id)));
        let mut used: HashSet<String> = HashSet::new();
        let mut mapped: HashSet<String> = HashSet::new();
        for child in children {
            ensure!(child.id != 0 && !child.fname.is_empty(), "WPS returned an invalid directory entry under {prefix}");
            let raw = child.fname.as_str();
            names.entry((group_id, parent_id, raw.to_lowercase()))
                .and_modify(|id| *id = 0).or_insert(child.id);
            let logical = if child.is_folder() { raw } else {
                // An existing literal name takes precedence. A previously
                // mapped file remains readable if its rule is disabled.
                let bound = |leaf:&str| self.baseline.get(&format!("{prefix}/{leaf}"))
                    .is_some_and(|b| b.remote_id==child.id && b.group_id==group_id
                        && b.parent_id==parent_id && b.kind=="file" && b.remote_name==raw);
                let prior = if bound(raw) {Some(raw)} else {
                    raw.rsplit_once('.').map(|(name,_)| name).filter(|s| bound(s))
                }.or_else(|| {
                    if !raw.rsplit_once('.')?.0.contains('.') { return None; }
                    let aliases = prior_leaves.get_or_init(|| {
                        let mut ids = std::collections::HashMap::new();
                        for (path, b) in &self.baseline {
                            if b.kind != "file" || b.remote_id <= 0 { continue; }
                            let leaf = split_parent(path).1;
                            ids.entry((b.group_id, b.remote_id)).and_modify(|v| *v = None)
                                .or_insert(Some((leaf, b.remote_name.as_str())));
                        }
                        ids
                    });
                    let (leaf, name) = aliases.get(&(group_id, child.id)).copied().flatten()?;
                    (name == raw && cloudsync_base::extension_rules::bound_leaf(leaf, raw, false)).then_some(leaf)
                });
                self.extension_rules.logical(raw, cloudsync_base::processor_policy::NameMode::Plain,prior)?
            };
            let base = safe_segment(logical, child.id);
            if logical!=raw {
                ensure!(base==logical && !used.contains(&base.to_lowercase()),
                    "extension rule name collision under {prefix}");
                mapped.insert(base.to_lowercase());
            } else {
                ensure!(!mapped.contains(&base.to_lowercase()), "extension rule name collision under {prefix}");
            }
            // The reserved local work/index namespace is never mapped or
            // traversed, even if a same-name object already exists remotely.
            if base.eq_ignore_ascii_case(model::WORK){
                filtered.insert(prefix.to_owned());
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
                filtered.insert(prefix.to_owned());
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
                self.walk_remote(&path_for_children, group_id, child.id, depth + 1, rules, out, filtered, names, prior_leaves)?;
            }
        }
        Ok(())
    }

    fn scan_local(&self, rules: &Rules) -> Result<(BTreeMap<String, Entry>,BTreeMap<String,cloudsync_base::upload_source::UploadSourceError>)> {
        let prefixes: Vec<String> = self.roots.iter().map(|r| r.display.clone()).collect();
        let _shell_results=self.seed_only_scope.is_none().then(||rules.publish_shell_scope(&self.w.state,Some(&prefixes)));
        for prefix in &prefixes {
            let path = self.w.path(prefix)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) => ensure!(metadata.is_dir() && !metadata.file_type().is_symlink(), "WPS sync root is not a local directory: {prefix}"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ensure!(self.seed_only_scope.is_none(),"saved-seed selected local directory must already exist");
                fs::create_dir(&path).with_context(|| format!("create local WPS sync root {prefix}"))?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(provider)=self.provider.as_ref(){
            provider.reconcile_exclusions(&self.w,&prefixes,rules)?;
        }
        // A real file can lose its Cloud Filter tag without changing size,
        // timestamp or file ID. A synthetic placeholder digest is never a
        // cached digest of that file's bytes. Clean placeholders return
        // directly from the platform read in inspect_content().
        let mut old: Entries = self.baseline.iter().filter(|(_,base)| base.kind != "file"
            || base.hash != WpsIdentity::synthetic_hash(base.group_id, base.remote_id, base.fver, base.remote_size, &base.fsha))
            .map(|(path, base)| (path.clone(), base.local_entry())).collect();
        let mut out = BTreeMap::new();
        let old_lookup = std::mem::take(&mut old);
        #[cfg(windows)]
        let scan_provenance_error=std::cell::RefCell::new(None);
        #[cfg(windows)]
        let scope:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        let stored=|key:&str|self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[key],|r|r.get::<_,String>(0)).optional();
        let unproven:BTreeSet<String>=stored("scan_unproven")?.map(|v|serde_json::from_str(&v).context("invalid stored WPS unproven scan evidence")).transpose()?.unwrap_or_default();
        let last_scan=stored("last_scan")?.map(|v|v.parse::<u64>().context("invalid stored WPS scan-time evidence")).transpose()?;
        self.w.set_unproven(unproven.clone());
        self.w.begin_scan(last_scan);
        let deferred=self.w.scan_each_filtered_deferred(
            false,
            |name| Ok(old_lookup.get(name).cloned()),
            |name, entry, _| {
                if is_root(&prefixes, &name) {
                    return Ok(());
                }
                if entry.kind=="file"{cloudsync_base::upload_source::scan_resolved(&self.w.path(&name)?,&entry.file_key,entry.size);}
                out.insert(name, entry);
                Ok(())
            },
            |name,_| {
                #[cfg(windows)]
                if let Err(e)=audit_native_replacement_scan_leaf(&self.w,name,Some(&scope)){
                    let mut error=scan_provenance_error.borrow_mut();
                    if error.is_none(){*error=Some(e)}
                    return false
                }
                self.is_synced_path(rules,name)
            },
        )?;
        #[cfg(windows)]
        if let Some(error)=scan_provenance_error.into_inner(){return Err(error)}
        #[cfg(windows)]
        if let Some(provider)=self.provider.as_ref(){
            if deferred.is_empty(){provider.finish_scope_moves(&self.w,&out);}
        }
        // A baseline keeps its digest until the change is transferred. Its time
        // proves nothing if the edit left the same one, or if this scan did not
        // see the file: it is on hold, excluded or missing.
        let still:BTreeSet<String>=self.baseline.iter().filter(|(path,base)|base.kind=="file"
            &&out.get(*path).is_none_or(|e|e.modified==base.local_mtime&&!base.local_matches(e)))
            .map(|(path,_)|path.clone()).collect();
        let proven=self.w.finished_scan();
        if proven.is_some()||still!=unproven{
            let t=self.db.unchecked_transaction()?;
            let mut put=t.prepare_cached("INSERT INTO wps_meta VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value")?;
            if let Some(started)=proven{put.execute(params!["last_scan",started.to_string()])?;}
            if still!=unproven{put.execute(params!["scan_unproven",serde_json::to_string(&still)?])?;}
            drop(put);t.commit()?;
            // Publish the committed unproven set before exposing its newer
            // clock, including to concurrent readers of a Workspace clone.
            self.w.set_unproven(still);
            if let Some(started)=proven{self.w.scan_stored(started);}
        }
        Ok((out,deferred))
    }

    fn subtree_remote_changed(&self, prefix: &str, remote: &BTreeMap<String, RemoteNode>) -> bool {
        let slash_prefix = format!("{prefix}/");
        let range = (
            std::ops::Bound::Included(slash_prefix.as_str()),
            std::ops::Bound::Unbounded,
        );
        for (path, base) in self
            .baseline
            .range::<str, _>(range)
            .take_while(|(p, _)| p.starts_with(&slash_prefix))
        {
            let Some(node) = remote.get(path) else { return true };
            if !matches_base_remote(base, node) {
                return true;
            }
        }
        remote
            .range::<str, _>(range)
            .take_while(|(p, _)| p.starts_with(&slash_prefix))
            .any(|(path, node)| !node.is_root && !self.baseline.contains_key(path))
    }

    fn subtree_local_changed(&self, prefix: &str, local: &BTreeMap<String, Entry>) -> bool {
        let slash_prefix = format!("{prefix}/");
        let range = (
            std::ops::Bound::Included(slash_prefix.as_str()),
            std::ops::Bound::Unbounded,
        );
        for (path, entry) in local
            .range::<str, _>(range)
            .take_while(|(p, _)| p.starts_with(&slash_prefix))
        {
            match self.baseline.get(path) {
                None => return true,
                Some(base) if !base.local_matches(entry) => return true,
                _ => {}
            }
        }
        false
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn take_namespace_fixture_fault(&mut self,fault:NamespaceFixtureFault)->bool{
        if self.namespace_fixture_fault==Some(fault){self.namespace_fixture_fault=None;true}else{false}
    }

    /// Detect unambiguous file renames/moves before the ordinary three-way
    /// plan. Remote moves are paired by stable `(group_id, file_id)`; local
    /// moves are paired only when exactly one missing baseline file and one new
    /// local file share a content hash. Interactive review also requires
    /// the same physical file. Equal bytes alone do not prove a rename.
    fn reconcile_file_renames(
        &mut self,
        local: &mut BTreeMap<String, Entry>,
        remote: &mut BTreeMap<String, RemoteNode>,
        recycle:&mut LocalRecycleShield,
        report:&mut PassReport,
    ) -> Result<Option<anyhow::Error>> {
        let review_absences=report.ask_missing;
        let mut waiting=None;
        let root_display: Vec<String> = self.roots.iter().map(|r| r.display.clone()).collect();
        let parent_ready_local = |parent: &str, local: &BTreeMap<String, Entry>| {
            parent.is_empty() || root_display.iter().any(|r| r == parent) || local.get(parent).is_some_and(|e| e.kind == "dir")
        };
        // 1. Remote renames/moves by stable ID -> rename local in place.
        // Only snapshot missing baseline files (zero work on steady-state passes)
        // and index remote files by `(group_id, id)` for O(1) lookup.
        let missing_files: Vec<(String, Baseline)> = self
            .baseline
            .iter()
            .filter(|(p, b)| b.kind == "file" && !remote.contains_key(*p))
            .map(|(p, b)| (p.clone(), b.clone()))
            .collect();
        let mut remote_file_by_id: std::collections::HashMap<(i64, i64), Vec<String>> =
            std::collections::HashMap::new();
        if !missing_files.is_empty() {
            for (path, n) in remote.iter() {
                if n.kind == "file" {
                    remote_file_by_id
                        .entry((n.group_id, n.id))
                        .or_default()
                        .push(path.clone());
                }
            }
        }
        for (old, base) in &missing_files {
            if remote.contains_key(old) {
                continue;
            }
            let Some((new_path, node)) = remote_file_by_id
                .get(&(base.group_id, base.remote_id))
                .and_then(|paths| paths.iter().find(|p| p.as_str() != old.as_str()))
                .and_then(|p| remote.get(p).map(|n| (p.clone(), n.clone())))
            else {
                continue;
            };
            let Some(local_old) = local.get(old).cloned() else { continue };
            if local_old.kind != "file" || local.contains_key(&new_path)
                || scan_hold_intersects(&report.scan_deferred_paths, old) || scan_hold_intersects(&report.scan_deferred_paths, &new_path) {
                continue;
            }
            if recycle.target(old,base.group_id,base.parent_id,&base.remote_name,base.remote_id)||
                recycle.target(&new_path,node.group_id,node.parent_id,&node.remote_name,node.id){
                recycle.add_path(old)?;recycle.add_path(&new_path)?;continue;
            }
            if !self.native_replacement_rename_clear(&old,&new_path)?{continue;}
            match self.require_upload_file_rename_clear(old,base.group_id,base.parent_id,&base.remote_name,base.remote_id,
                &new_path,node.group_id,node.parent_id,&node.remote_name,node.id,false){
                Err(e) if e.is::<cloudsync_workspace_state::transfer_intent::PendingTransferOverlap>()=>continue,
                Err(e)=>return Err(e),Ok(())=>{}
            }
            // Do not move a file over a different existing baseline witness.
            let old_raw=observe_remote_rename_baseline(&self.db,&self.baseline,old,&new_path,base)?;
            let (mut refreshed,same_content)=rebind_rename_baseline(base,&node,&local_old)?;
            // An old placeholder's synthetic hash is not a regular file
            // witness. Do not move/reidentify under a changed or unknown
            // content stamp in a provider-backed workspace.
            ensure!(same_content||self.provider.is_none(),"WPS provider rename content was not proved unchanged");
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
            #[cfg(windows)]
            {
                let from=self.w.path(old)?;let to=self.w.path(&new_path)?;
                if cloud::is_placeholder(&from){
                    // Keep the registered provider's current representation;
                    // the pathname move has no source-CAS claim. Do not replace
                    // an occupied destination even if it appeared after scan.
                    ensure!(self.provider.is_some(),"WPS placeholder rename provider unavailable");
                    self.ensure_local_unchanged(old,Some(&local_old))?;
                    let m=fs::symlink_metadata(&from)?;
                    ensure!(!local_old.file_key.is_empty()&&model::file_key(&from,&m)==local_old.file_key,"WPS placeholder rename source changed");
                    self.client.check_bound_sync_session()?;
                    move_remote_placeholder_noclobber(&from,&to)?;
                }else{
                    ensure!(!base.local_file_key.is_empty()&&base.local_file_key==local_old.file_key,
                        "WPS remote rename prior local identity changed; file retained");
                    rename_ordinary_local_held(&self.w,old,&new_path,&local_old,||self.client.check_bound_sync_session())
                        .with_context(|| format!("apply remote WPS rename {old} -> {new_path}"))?;
                }
            }
            #[cfg(not(windows))]
            fs::rename(self.w.path(old)?, self.w.path(&new_path)?).with_context(|| format!("apply remote WPS rename {old} -> {new_path}"))?;
            let mut moved_local = local_old.clone();
            if same_content{
                if let Some(next) = self.placeholder_identity(&new_path, &node) {
                    self.settle_placeholder_after_move(&new_path, &next, &mut moved_local, &mut refreshed)?;
                } else if self.provider.is_some() && Self::placeholder_eligible(&new_path) {
                    #[cfg(windows)]
                    if let Ok(dest) = self.w.path(&new_path) {
                        let _ = cloud::mark_resident_synced(&dest, &moved_local);
                    }
                }
            }
            // Both local observations are complete. Keep the old raw witness
            // until the exact old/new SQL transition commits.
            #[cfg(feature="owned-wps-loopback-fixture")]
            {
                let fail=self.take_namespace_fixture_fault(NamespaceFixtureFault::RemoteLocalSettle);
                settle_remote_rename_baseline_inner(&mut self.db,&mut self.baseline,old,&new_path,&old_raw,refreshed,fail)?;
            }
            #[cfg(not(feature="owned-wps-loopback-fixture"))]
            settle_remote_rename_baseline(&mut self.db,&mut self.baseline,old,&new_path,&old_raw,refreshed)?;
            local.remove(old);
            local.insert(new_path.clone(), moved_local);
            Self::activity(&new_path, cloudsync_base::sync_protocol::ENTRY_MOVED, cloudsync_base::sync_protocol::ItemKind::File, base.size);
            if self.provider.is_some(){
                if let (Ok(old_path),Ok(new_path))=(self.w.path(old),self.w.path(&new_path)){
                    super::explorer_progress::refresh_confirmed_move(&self.w.root,&old_path,&new_path);
                }
            }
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
            if scan_hold_intersects(&report.scan_deferred_paths, &old) || scan_hold_intersects(&report.scan_deferred_paths, &new_path) { continue; }
            let Some(base) = self.baseline.get(&old).cloned() else { continue };
            let Some(entry) = local.get(&new_path).cloned() else { continue };
            if review_absences && (base.local_file_key.is_empty() || base.local_file_key != entry.file_key) {
                continue;
            }
            let Some(old_remote) = remote.get(&old).cloned() else { continue };
            let (new_parent, new_segment) = split_parent(&new_path);
            if model::is_reserved_dot_segment(new_segment) || !parent_ready_local(new_parent, local) {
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
            ensure!(old_remote.parent_id == base.parent_id && old_remote.remote_name == base.remote_name,
                "WPS rename source binding changed");
            let wire_name = if split_parent(&old).1 == new_segment {
                base.remote_name.clone()
            } else { self.stored_file_name(new_segment)? };
            ensure!(split_parent(&old).1 == new_segment || wire_name != base.remote_name,
                "WPS extension rule rename aliases its source");
            let new_segment = wire_name.as_str();
            let renamed = new_segment != base.remote_name;
            let moved = target_group != base.group_id || target_parent != base.parent_id;
            if renamed || moved {
                if renamed {
                    self.reserve_wire_name(base.group_id, base.parent_id, new_segment, Some(base.remote_id))?;
                }
                if moved {
                    self.reserve_wire_name(target_group, target_parent, new_segment, None)?;
                }
                let target_id=if target_group==old_remote.group_id {old_remote.id} else {0};
                if recycle.target(&old,old_remote.group_id,old_remote.parent_id,&old_remote.remote_name,old_remote.id)||
                    recycle.target(&new_path,target_group,target_parent,new_segment,target_id)||
                    (renamed&&moved&&recycle.target(&old,old_remote.group_id,old_remote.parent_id,new_segment,old_remote.id)){
                    recycle.add_path(&old)?;recycle.add_path(&new_path)?;continue;
                }
                if !self.native_replacement_rename_clear(&old,&new_path)?{continue;}
                match self.require_upload_file_rename_clear(&old,old_remote.group_id,old_remote.parent_id,&old_remote.remote_name,old_remote.id,
                    &new_path,target_group,target_parent,new_segment,target_id,renamed&&moved){
                    Err(e) if e.is::<cloudsync_workspace_state::transfer_intent::PendingTransferOverlap>()=>continue,
                    Err(e)=>return Err(e),Ok(())=>{}
                }
            }
            if renamed || moved {
                #[cfg(feature="owned-wps-loopback-fixture")]
                let fail_arm=self.take_namespace_fixture_fault(NamespaceFixtureFault::Arm);
                #[cfg(feature="owned-wps-loopback-fixture")]
                remote_namespace::arm(&mut self.db,&old,&new_path,&base,target_group,target_parent,new_segment,false,fail_arm)?;
                #[cfg(not(feature="owned-wps-loopback-fixture"))]
                remote_namespace::arm(&mut self.db,&old,&new_path,&base,target_group,target_parent,new_segment,false)?;
            }
            // Where a refused second request has left the file in the cloud.
            let mut reached=None;
            let mut submit=||->Result<()>{
                if renamed {
                    self.client.rename_node_once(base.group_id, base.remote_id, new_segment).with_context(|| format!("rename WPS file {old} -> {new_segment}"))?;
                    if moved {
                        let intermediate=self.confirm_rename_move(base.remote_id,new_segment,base.parent_id,base.group_id)?;
                        let observed=RemoteNode::from_file(old.clone(),&intermediate,base.parent_id,false);
                        ensure!(rename_content_unchanged(&base,&observed),"WPS rename intermediate content unproved; move held");
                        reached=Some(observed);
                    }
                }
                if moved {
                    self.client.move_node_once(base.group_id, base.remote_id, target_group, target_parent).with_context(|| format!("move WPS file {old} -> {new_path}"))?;
                }
                Ok(())
            };
            if let Err(error)=submit() {
                // Never sent or refused is a known result. Only this file waits,
                // and the next pass looks at the cloud before it asks again.
                if !wps365_sdk::client::is_namespace_unchanged_error(&error){return Err(error);}
                let renamed_only=format!("{}/{}",split_parent(&old).0,split_parent(&new_path).1);
                match reached.filter(|_|!self.baseline.contains_key(&renamed_only)) {
                    Some(node)=>{
                        let (updated,_)=rebind_rename_baseline(&base,&node,&entry)?;
                        #[cfg(feature="owned-wps-loopback-fixture")]
                        remote_namespace::settle(&mut self.db,&old,&renamed_only,&updated,false)?;
                        #[cfg(not(feature="owned-wps-loopback-fixture"))]
                        remote_namespace::settle(&mut self.db,&old,&renamed_only,&updated)?;
                        self.baseline.remove(&old);
                        self.baseline.insert(renamed_only.clone(),updated);
                    }
                    None=>remote_namespace::clear(&self.db)?,
                }
                for path in [&old,&new_path,&renamed_only]{report.hold(path);}
                waiting.get_or_insert(error);
                continue;
            }
            if renamed || moved {
                let metadata = self.confirm_rename_move(base.remote_id, &new_segment, target_parent, target_group)?;
                let node = RemoteNode::from_file(new_path.clone(), &metadata, target_parent, false);
                let (mut updated,same_content)=rebind_rename_baseline(&base,&node,&entry)?;
                ensure!(same_content||self.provider.is_none(),"WPS provider move content was not proved unchanged; baseline retained");
                let mut moved_entry = entry.clone();
                if same_content{
                    if let Some(next) = self.placeholder_identity(&new_path, &node) {
                        self.settle_placeholder_after_move(&new_path, &next, &mut moved_entry, &mut updated)?;
                    } else if self.provider.is_some() && Self::placeholder_eligible(&new_path) {
                        #[cfg(windows)]
                        if let Ok(dest) = self.w.path(&new_path) {
                            let _ = cloud::mark_resident_synced(&dest, &moved_entry);
                        }
                    }
                }
                #[cfg(feature="owned-wps-loopback-fixture")]
                let fail_settle=self.take_namespace_fixture_fault(NamespaceFixtureFault::Settle);
                #[cfg(feature="owned-wps-loopback-fixture")]
                remote_namespace::settle(&mut self.db,&old,&new_path,&updated,fail_settle)?;
                #[cfg(not(feature="owned-wps-loopback-fixture"))]
                remote_namespace::settle(&mut self.db,&old,&new_path,&updated)?;
                remote.remove(&old);
                remote.insert(new_path.clone(), node.clone());
                self.baseline.remove(&old);
                local.insert(new_path.clone(), moved_entry.clone());
                self.baseline.insert(new_path.clone(), updated);
                // Keep the old remote entry visible in the map? The old path
                // no longer exists; planning will see missing old baseline.
                let _ = old_remote;
                Self::activity(&new_path, cloudsync_base::sync_protocol::ENTRY_MOVED, cloudsync_base::sync_protocol::ItemKind::File, moved_entry.size);
                if self.provider.is_some(){
                    if let (Ok(old_path),Ok(new_path))=(self.w.path(&old),self.w.path(&new_path)){
                        super::explorer_progress::refresh_confirmed_move(&self.w.root,&old_path,&new_path);
                    }
                }
            }
        }
        Ok(waiting)
    }

    /// Rename/move API calls may be eventually consistent. Require metadata to
    /// confirm the exact target name/parent/group before moving the local entry
    /// or baseline; a stale or failed move must not be recorded as successful.
    fn confirm_rename_move(&self, file_id: i64, expected_name: &str, expected_parent: i64, expected_group: i64) -> Result<WpsFile> {
        let mut last = None;
        for attempt in 0..8 {
            let metadata = self.client.metadata(file_id)?;
            if metadata.id == file_id && metadata.fname == expected_name && metadata.parentid == expected_parent && metadata.groupid == expected_group {
                // Metadata's legacy WpsFile defaults are not evidence of a
                // live root child. Corroborate once using the existing complete
                // terminal listing of exactly the intended parent. An
                // ambiguous/missing row holds, not a second mutation.
                let listed=self.client.observe_delete_target(expected_group,expected_parent,file_id,expected_name)?
                    .context("WPS namespace completion missing from exact parent listing")?;
                require_namespace_completion(&metadata,&listed)?;
                return Ok(listed);
            }
            last = Some(metadata);
            if attempt < 7 {
                cloudsync_transfer_io::sleep(Duration::from_millis(150 * (attempt as u64 + 1).min(4)));
            }
        }
        bail!(
            "WPS rename/move was not confirmed for file {file_id}: expected name {expected_name:?}, parent {expected_parent}, group {expected_group}; last metadata {last:?}"
        );
    }

    fn local_retained_info_for(
        &self,
        path: &str,
        le: &Entry,
        base: &Baseline,
    ) -> Result<cloudsync_base::sync_decision::LocalRetainedInfo> {
        let dir = self.w.path(path)?;
        let (children, has_special) = cloudsync_base::sync_decision::count_local_dir_children(&dir);
        let rules = Rules::read(&self.w.state).ok();
        let has_excluded = rules.as_ref().is_some_and(|r| {
            walkdir::WalkDir::new(&dir)
                .follow_links(false)
                .min_depth(1)
                .max_depth(3)
                .into_iter()
                .filter_map(|e| e.ok())
                .take(200)
                .any(|e| {
                    e.path()
                        .strip_prefix(&self.w.root)
                        .ok()
                        .and_then(|rel| rel.to_str())
                        .map(|s| s.replace('\\', "/"))
                        .is_some_and(|rel| !self.is_synced_path(r, &rel))
                })
        });
        let blocked = if has_special { "reparse-or-symlink" } else { "" };
        cloudsync_base::sync_decision::LocalRetainedInfo::capture(
            &(
                path,
                base.group_id,
                base.parent_id,
                base.remote_id,
                &base.remote_name,
                &le.file_key,
            ),
            children,
            has_excluded,
            blocked,
        )
    }

    fn plan(
        &mut self,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        recycle: &LocalRecycleShield,
        report: &mut PassReport,
        local_retained_decision: &cloudsync_base::sync_decision::LocalRetainedDecision,
    ) -> Result<(Vec<Action>, bool)> {
        enum PlanBaselineOp {
            Save(String, Baseline),
            Remove(String),
            RemoveTree(String),
        }
        let mut paths: BTreeSet<String> = BTreeSet::new();
        paths.extend(local.keys().cloned());
        paths.extend(remote.iter().filter(|(_, n)| !n.is_root).map(|(p, _)| p.clone()));
        paths.extend(self.baseline.keys().cloned());
        let mut actions = Vec::new();
        let mut skip: BTreeSet<String> = BTreeSet::new();
        let mut restore_local: BTreeSet<String> = BTreeSet::new();
        let mut restore_remote: BTreeSet<String> = BTreeSet::new();
        let mut pending_bookkeeping=false;
        let pending_targets=upload_confirmation::UploadTargets::load(&self.db)?;
        let has_pending_revisions = !pending_targets.is_empty();
        let shared_pending=self.shared_upload_journal()?;
        let shared_active=shared_pending.as_ref().map(|j|j.active_operations()).transpose()?.is_some_and(|ids|!ids.is_empty());
        let mut baseline_ops: Vec<PlanBaselineOp> = Vec::new();
        let protect_originals = report.ask_missing && (self.track_original_recovery
            || remote_original_receipt::has_receipts(&self.db)?);
        // Defer only the matched bookkeeping target, not unrelated paths.
        // Return a separate incomplete-pass flag after other legal actions.
        macro_rules! protect_bookkeeping{
            ($path:expr,$subtree:expr,$skip_children:expr)=>{
                if has_pending_revisions && (pending_targets.intersects($path,self.baseline.get($path),remote.get($path))
                    || ($subtree && pending_planner_bookkeeping(&self.db,$path,self.baseline.get($path),remote.get($path),remote,true)?)){
                    pending_bookkeeping=true;
                    if $skip_children||deferred_planner_directory_topology(self.baseline.get($path),remote.get($path)){
                        skip.insert(($path).to_string());
                    }
                    continue;
                }
            }
        }

        for path in paths {
            if scan_hold_intersects(&report.scan_deferred_paths,&path){continue}
            if shared_active{
                let journal=shared_pending.as_ref().context("active shared upload authority missing")?;
                let check=(||->Result<()>{
                    journal.require_path_clear(&path)?;
                    if let Some(base)=self.baseline.get(&path){
                        if base.group_id>0&&base.parent_id>=0&&base.remote_id>=0&&!base.remote_name.is_empty(){journal.require_clear(&path,base.group_id,base.parent_id,&base.remote_name,base.remote_id)?;}
                    }
                    if let Some(node)=remote.get(&path){
                        if node.group_id>0&&node.parent_id>=0&&node.id>=0&&!node.remote_name.is_empty(){journal.require_clear(&path,node.group_id,node.parent_id,&node.remote_name,node.id)?;}
                    }
                    Ok(())
                })();
                match check{
                    Err(e) if e.is::<cloudsync_workspace_state::transfer_intent::PendingTransferOverlap>()=>{
                        pending_bookkeeping=true;
                        if deferred_planner_directory_topology(self.baseline.get(&path),remote.get(&path)){skip.insert(path.clone());}
                        continue;
                    }
                    Err(e)=>return Err(e),
                    Ok(())=>{}
                }
            }
            if planner_path_skipped(&skip,&path){
                continue;
            }
            // Exact protected item or unsafe parent dependency skipped; stable
            // observed ancestors retain their old baseline but not siblings.
            if recycle.retain_baseline(&path){continue}
            let mut base = self.baseline.get(&path).cloned();
            let l = local.get(&path);
            let r = remote.get(&path);

            // Pending creates (including a still-absent remote) and updates
            // cannot be dispatched again. Keep planning unrelated siblings.
            // Explicit drive-root block recovery must also pass the stricter
            // target, archive and single-use checks in stage_upload_revision.
            if has_pending_revisions && !(r.is_none() && base.is_none()
                && l.is_some_and(|e| e.kind=="file" && e.size>=20*1024*1024)
                && self.client.plain_block_recovery_enabled()
                && std::env::var_os("CLOUDSYNC_WPS_RECOVER_ROOT_BLOCK_REVISION").is_some()) {
                protect_bookkeeping!(&path,false,false);
            }
            if planner_path_skipped(&restore_local, &path) {
                if let Some(node) = r {
                    if node.kind == "dir" {
                        if !l.is_some_and(|e| e.kind == "dir") {
                            actions.push(Action::CreateLocalDir { path: path.clone() });
                        } else {
                            protect_bookkeeping!(&path,false,false);
                            let refreshed = Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver);
                            if base.as_ref() != Some(&refreshed) {
                                baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
                                self.baseline.insert(path.clone(), refreshed);
                            }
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
                    protect_bookkeeping!(&path,false,false);
                    baseline_ops.push(PlanBaselineOp::Remove(path.clone()));
                    self.baseline.remove(&path);
                }
                continue;
            }
            if planner_path_skipped(&restore_remote, &path) {
                if let Some(entry) = l {
                    if entry.kind == "dir" {
                        if !r.is_some_and(|n| n.kind == "dir") {
                            actions.push(Action::CreateRemoteDir { path: path.clone() });
                        }
                    } else {
                        let action=restore_remote_file_action(&path,entry,base.as_ref(),r);
                        if matches!(&action,Action::Conflict{..})&&r.is_some_and(|node|node.kind=="dir"){
                            skip.insert(path.clone());
                        }
                        actions.push(action);
                    }
                } else if self.baseline.contains_key(&path) {
                    // Local deleted this path while another part of the subtree
                    // changed: recreate the remote from what remains locally.
                    protect_bookkeeping!(&path,false,false);
                    baseline_ops.push(PlanBaselineOp::Remove(path.clone()));
                    self.baseline.remove(&path);
                }
                continue;
            }

            // A wake-up is not evidence of the user's intent for this name.
            // Hold both deletion and restoration until a desktop decision.
            if report.ask_missing && l.is_none() && base.is_some() {
                if let Some(node) = r.filter(|n| !n.is_root) {
                    protect_bookkeeping!(&path, true, true);
                    let item = self.review_missing(&path, remote, &report.filtered_directories, protect_originals)?;
                    let (action, kind) = if item.file {
                        ("wps-retained-remote-file", cloudsync_base::sync_protocol::ItemKind::File)
                    } else {
                        ("wps-retained-remote-dir", cloudsync_base::sync_protocol::ItemKind::Dir)
                    };
                    // Recent activity is bounded. The separate paged
                    // decision contains every item and its reviewed scope.
                    if report.missing_items.len() < 20 {
                        Self::activity(&path, action, kind, node.size);
                    }
                    report.retain_missing(&path, item);
                    skip.insert(path);
                    continue;
                }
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
                    protect_bookkeeping!(&path,false,false);
                    baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
                    self.baseline.insert(path.clone(), refreshed);
                    continue;
                }
                if le.kind == "file" && re.kind == "file" {
                    #[cfg(windows)]
                    if let Some(prior) = base.as_mut() {
                        if self.uploaded_checksum_arrived(&path,prior,re)? {
                            prior.fsha = re.fsha.clone();
                            baseline_ops.push(PlanBaselineOp::Save(path.clone(),prior.clone()));
                            self.baseline.insert(path.clone(),prior.clone());
                        }
                    }
                    let already_synced_match = base.as_ref().is_some_and(|b| {
                        b.kind == "file" && b.local_matches(le) && matches_base_remote(b, re)
                    });
                    if !already_synced_match {
                        if let Some(identity) = self.clean_placeholder(&path, le) {
                        if identity.group_id == re.group_id && identity.file_id == re.id && identity.fver == re.fver && identity.size == re.size && identity.fsha == re.fsha {
                            // The local clean placeholder already represents the
                            // current remote version (for example after a crash
                            // between updating the placeholder and committing the
                            // baseline). Adopt it instead of treating the
                            // synthetic hash as a local edit or conflict.
                            let mut refreshed = Baseline::from_parts(&identity.entry(), &re.as_file(), re.parent_id);
                            refreshed.local_file_key = le.file_key.clone();
                            // Re-observing our own clean placeholder must not
                            // erase confirmed history needed on a later pass.
                            if let Some(prior)=base.as_ref().filter(|b|matches_base_remote(b,re)
                                && b.parent_id==re.parent_id && b.remote_name==re.remote_name
                                && b.local_file_key==le.file_key && b.local_matches(le)) {
                                refreshed.upload_revision=prior.upload_revision.clone();
                            }
                            protect_bookkeeping!(&path,false,false);
                            if base.as_ref() != Some(&refreshed) {
                                baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
                                self.baseline.insert(path.clone(), refreshed);
                            }
                            continue;
                        }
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
                            protect_bookkeeping!(&path,false,false);
                            if refreshed != base {
                                baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
                                self.baseline.insert(path.clone(), refreshed);
                            }
                        }
                        (None, Some(re)) if re.kind == "dir" => {
                            if self.subtree_remote_changed(&path, remote) || !self.options.delete_remote {
                                restore_local.insert(path.clone());
                                actions.push(Action::CreateLocalDir { path: path.clone() });
                            } else {
                                actions.push(Action::DeleteRemoteDir { path: path.clone() });
                                skip.insert(path.clone());
                            }
                        }
                        (Some(le), None) if le.kind == "dir" => {
                            let choice = local_retained_decision
                                .choices
                                .get(&path)
                                .copied()
                                .filter(|_| local_retained_decision.prior.contains_key(&path))
                                .unwrap_or(cloudsync_base::sync_decision::LocalRetainedChoice::Hold);
                            match choice {
                                cloudsync_base::sync_decision::LocalRetainedChoice::KeepAndUpload => {
                                    restore_remote.insert(path.clone());
                                    actions.push(Action::CreateRemoteDir { path: path.clone() });
                                }
                                cloudsync_base::sync_decision::LocalRetainedChoice::ExcludeLocal => {
                                    if cloudsync_base::sync_decision::exclude_local_dir(&self.w.state, &path).is_ok() {
                                        skip.insert(path.clone());
                                        report.refresh_after_repair = true;
                                        continue;
                                    }
                                    actions.push(Action::DeleteLocalDir { path: path.clone() });
                                }
                                cloudsync_base::sync_decision::LocalRetainedChoice::RecycleLocal => {
                                    let recycled = self
                                        .local_retained_info_for(&path, le, &base)
                                        .ok()
                                        .is_some_and(|info| {
                                            info.blocked.is_empty()
                                                && local_retained_decision.prior.get(&path) == Some(&info)
                                                && cloudsync_base::sync_decision::move_dir_to_recycle_bin(
                                                    &self.w.root,
                                                    &path,
                                                    &le.file_key,
                                                )
                                                .is_ok()
                                        });
                                    if recycled {
                                        protect_bookkeeping!(&path, true, true);
                                        baseline_ops.push(PlanBaselineOp::RemoveTree(path.clone()));
                                        remove_baseline_subtree(&mut self.baseline, &path);
                                        skip.insert(path.clone());
                                        report.refresh_after_repair = true;
                                        continue;
                                    }
                                    actions.push(Action::DeleteLocalDir { path: path.clone() });
                                }
                                cloudsync_base::sync_decision::LocalRetainedChoice::Hold => {
                                    if self.subtree_local_changed(&path, local) || !self.options.delete_local {
                                        restore_remote.insert(path.clone());
                                        actions.push(Action::CreateRemoteDir { path: path.clone() });
                                    } else {
                                        // Do NOT call skip.insert(path.clone()): unchanged synced
                                        // children must run Phase 3 DeleteLocalFile /
                                        // DeleteLocalPlaceholder so an otherwise empty folder can
                                        // be cleanly removed in Phase 4.
                                        actions.push(Action::DeleteLocalDir { path: path.clone() });
                                    }
                                }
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
                            protect_bookkeeping!(&path,true,true);
                            baseline_ops.push(PlanBaselineOp::RemoveTree(path.clone()));
                            remove_baseline_subtree(&mut self.baseline, &path);
                        }
                        _ => {
                            actions.push(Action::Conflict { path: path.clone() });
                            skip.insert(path.clone());
                        }
                    }
                }
                Some(base) if base.kind == "file" => match (l, r) {
                    (None, None) => {
                        protect_bookkeeping!(&path,false,false);
                        baseline_ops.push(PlanBaselineOp::Remove(path.clone()));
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
                        protect_bookkeeping!(&path,false,true);
                        baseline_ops.push(PlanBaselineOp::Remove(path.clone()));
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
                        } else if self.active_reconcile_paths.contains(&path) {
                            actions.push(Action::UpdateFile { path: path.clone() });
                        } else {
                            // Content and remote revision are unchanged. Update
                            // cached local metadata only when it actually changed.
                            let mut refreshed = base.clone();
                            refreshed.local_mtime = le.modified;
                            refreshed.local_file_key = le.file_key.clone();
                            protect_bookkeeping!(&path,false,false);
                            if refreshed != base {
                                baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
                                self.baseline.insert(path.clone(), refreshed);
                            }
                        }
                    }
                    _ => {
                        actions.push(Action::Conflict { path: path.clone() });
                        skip.insert(path.clone());
                    }
                },
                _ => match (l, r) {
                    (Some(le), Some(re)) if le.kind == "dir" && re.kind == "dir" => {
                        let mut refreshed = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                        refreshed.local_mtime = le.modified;
                        refreshed.local_file_key = le.file_key.clone();
                        protect_bookkeeping!(&path,false,false);
                        baseline_ops.push(PlanBaselineOp::Save(path.clone(), refreshed.clone()));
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
        if !baseline_ops.is_empty() {
            let tx = self.db.unchecked_transaction()?;
            for op in &baseline_ops {
                match op {
                    PlanBaselineOp::Save(path, value) => {
                        let data = serde_json::to_string(value)?;
                        tx.prepare_cached(
                            "INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",
                        )?
                        .execute(params![path, data])?;
                    }
                    PlanBaselineOp::Remove(path) => {
                        tx.prepare_cached("DELETE FROM wps_base WHERE path=?1")?
                            .execute([path])?;
                    }
                    PlanBaselineOp::RemoveTree(path) => {
                        delete_baseline_tree_exact(&tx, path)?;
                    }
                }
            }
            tx.commit()?;
        }
        actions.sort_by(|a, b| a.phase().cmp(&b.phase()).then_with(|| match a.phase() {
            1 => a.depth().cmp(&b.depth()).then_with(|| a.path().cmp(b.path())),
            4 => b.depth().cmp(&a.depth()).then_with(|| b.path().cmp(a.path())),
            0 => b.depth().cmp(&a.depth()),
            _ => a.path().cmp(b.path()),
        }));
        Ok((actions,pending_bookkeeping))
    }

    fn activity(path: &str, action: &str, kind: cloudsync_base::sync_protocol::ItemKind, size: u64) {
        #[cfg(debug_assertions)]
        if probe_pair::active() { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        cloudsync_base::sync_protocol::emit_activity(path, action, kind, size, now);
    }

    /// Open and verify a bounded (<20 MiB) saved-seed local source directly
    /// via the shared non-interfering `StableUploadSource` handle. No temporary
    /// full-source snapshot or physical archive copy is created.
    fn open_seed_only_upload_source(&self, path: &str, entry: &Entry) -> Result<(Arc<cloudsync_base::upload_source::StableUploadSource>, fs::File, String, u64, SeedOnlyHeldOriginal)> {
        ensure!(self.seed_only_scope.is_some(),"saved-seed source helper requires seed-only scope");
        let source = self.w.path(path)?;
        let placeholder = entry.kind == "file"
            && wps_placeholder_at(&source, path).ok().flatten().is_some_and(|id| id.hash() == entry.hash && id.size == entry.size);
        ensure!(!placeholder&&entry.size<20*1024*1024,"saved-seed staging requires small ordinary file");
        #[cfg(windows)]
        let (stable, reader, parent_lease) = {
            let selected=self.roots.first().context("saved-seed root unavailable")?;
            let parent=self.w.path(&selected.display)?;
            ensure!(source.parent()==Some(parent.as_path()),"saved-seed original outside selected child");
            let parent_lease=self.seed_only_owner.as_ref().context("saved-seed owner unavailable")?.hold_seed_only_child_directory(&parent)?;
            let stable=Arc::new(cloudsync_base::upload_source::StableUploadSource::open(&source)?);
            let reader=stable.open_reader()?;
            seed_only_held_path_matches(&reader,&source)?;
            ensure!(entry.kind=="file"&&!entry.file_key.is_empty()&&stable.legacy_file_key()==entry.file_key&&stable.len()==entry.size,
                "saved-seed original identity changed before staging");
            (stable, reader, parent_lease)
        };
        #[cfg(not(windows))]
        let (stable, reader, parent_lease):(Arc<cloudsync_base::upload_source::StableUploadSource>, fs::File, fs::File) = {
            let _ = (&source, entry);
            bail!("saved-seed source handle unsupported");
        };
        let mut input=cloudsync_transfer_io::file::Reader::new(&reader,0)?;
        let mut proof=cloudsync_transfer_io::source::ContentProofObserver::new(entry.size);
        let mut buffer = vec![0u8; 1024 * 1024];
        use std::io::Read;
        let mut size = 0u64;
        loop {
            let limit=entry.size.checked_sub(size).context("saved-seed staging exceeds expected length")?.saturating_add(1).min(buffer.len() as u64) as usize;
            let count = input.read(&mut buffer[..limit])?;
            if count == 0 {break;}
            let next=size.checked_add(count as u64).context("WPS staging byte count overflow")?;
            ensure!(next<=entry.size,"saved-seed staging exceeds expected length");
            proof.observe(&buffer[..count])?;
            size=next;
        }
        drop(input);
        let digest = proof.finish()?.digest();
        let hash = blake3::Hash::from_bytes(digest.blake3).to_hex().to_string();
        ensure!(size == entry.size && digest.bytes == entry.size && hash == entry.hash, "local file changed while staging: {path}");
        let held = SeedOnlyHeldOriginal{stable:stable.clone(),_parent:parent_lease,path:source.clone(),entry:entry.clone()};
        #[cfg(windows)]
        held.verify_identity(&source,&hash,size)?;
        Ok((stable, reader, hash, size, held))
    }

    // Exact local candidate retained before mutation in the bound private index.
    fn upload_archive_dir(&self)->Result<PathBuf>{
        self.w.verify()?;let state=self.w.state.canonicalize()?;ensure!(state==self.w.state,"upload history state replaced");let dir=state.join("wps-upload-history-v1");
        if !dir.exists(){
            #[cfg(windows)] cloudsync_base::managed_local_security::create_private(&dir)?;
            #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&dir)?;}
            #[cfg(not(any(windows,unix)))] bail!("upload history requires private local storage");
        }
        let md=fs::symlink_metadata(&dir)?;ensure!(md.is_dir()&&!md.file_type().is_symlink()&&dir.canonicalize()?==dir,"unsafe upload history directory");
        #[cfg(windows)] cloudsync_base::managed_local_security::private_dir(&dir)?;
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;ensure!(md.permissions().mode()&0o077==0,"upload history directory not private");}Ok(dir)
    }
    fn upload_archive_path(&self,r:&UploadRevision)->Result<PathBuf>{ensure!(r.id.len()==32&&r.id.bytes().all(|b|b.is_ascii_hexdigit())&&cloudsync_base::ordinary_file::valid_digest(&r.hash),"invalid upload revision");Ok(self.upload_archive_dir()?.join(format!("{}.revision",r.id)))}
    fn read_upload_revision(&self,r:&UploadRevision,out:&mut impl std::io::Write)->Result<()>{let p=self.upload_archive_path(r)?;
        #[cfg(windows)] let mut f=cloudsync_base::managed_local_security::private_archive_io(&p)?.reader();
        #[cfg(not(windows))] let mut f={let md=fs::symlink_metadata(&p)?;ensure!(md.is_file()&&!md.file_type().is_symlink(),"unsafe upload archive");cloudsync_transfer_io::file::input(&fs::File::open(&p)?)?};
        let got=cloudsync_base::ordinary_file::copy_checked(&mut f,out,r.size)?;ensure!(got.digest==r.hash&&got.size==r.size,"upload archive changed");Ok(())}
    // Both ordinary and saved-seed writes retain the small attempt metadata in
    // state.db/wps_upload_revision, never a local full-source copy or physical
    // v1 archive. Existing legacy .revision files remain readable for recovery.
    fn stage_metadata_upload_revision(&mut self,path:&str,file_key:&str,group_id:i64,parent_id:i64,remote_name:&str,existing:Option<&RemoteNode>,hash:&str,size:u64,native_generation:Option<String>,generated_link:bool,local_modified:u64)->Result<(UploadRevision,transfer_intent::Journal,transfer_intent::Source)>{
        ensure!(size<=i64::MAX as u64,"invalid metadata-only upload revision");
        let expected_id=existing.map_or(0,|n|n.id);let expected_ver=existing.map_or(0,|n|n.fver);
        ensure!(pending_upload_revision_for_target(&self.db,path,group_id,parent_id,remote_name,expected_id)?.is_none(),"A previous upload remains unconfirmed. Reconcile its stored revision before any retry; pending evidence preserved.");
        self.w.verify()?;
        if self.seed_only_scope.is_some(){
            #[cfg(windows)] self.seed_only_owner.as_ref().context("saved-seed owner unavailable")?.verify()?;
            self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::ArchiveInsert;
            self.seed_only_diag_revision=SeedOnlyRevisionObservation::Unknown;
        }
        let r=UploadRevision{id:uuid::Uuid::new_v4().simple().to_string(),hash:hash.into(),size};
        let prior_baseline_b3=exact_baseline_raw(&self.db,path)?.map(|raw|model::digest(raw.as_bytes()));
        let evidence=transfer_intent::Source::new(&r,path,file_key,group_id,parent_id,remote_name,expected_id,expected_ver,native_generation,generated_link,local_modified,prior_baseline_b3)?;
        let mut journal=transfer_intent::Journal::open(&self.w,&self.db,true)?.context("WPS shared transfer authority unavailable")?;
        // The source in state.db is authoritative. The existing sync index
        // keys below are DERIVED compatibility projections, not an authority
        // to send. No per-attempt JSON file or payload stage is created.
        journal.prepare(&evidence)?;
        let tx=self.db.transaction()?;
        tx.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![r.id,path,group_id,parent_id,remote_name,expected_id,expected_ver,r.hash,r.size])?;
        tx.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",params![format!("upload_source_v2_{}",r.id),serde_json::to_string(&evidence)?])?;
        UploadAttempt::stage(&tx,&r,file_key)?;tx.commit()?;
        if self.seed_only_scope.is_some(){
            self.seed_only_diag_revision=SeedOnlyRevisionObservation::Pending;
        }
        Ok((r,journal,evidence))
    }
    fn verify_seed_only_metadata_revision(&self,r:&UploadRevision)->Result<()>{
        #[cfg(windows)] self.seed_only_owner.as_ref().context("saved-seed owner unavailable")?.verify()?;
        ensure!(metadata_only_upload_revision(&self.db,&r.id)?,"saved-seed upload revision is not metadata-only");
        let physical=self.w.state.join("wps-upload-history-v1").join(format!("{}.revision",r.id));
        ensure!(fs::symlink_metadata(&physical).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
            "saved-seed upload unexpectedly created a physical archive copy");
        Ok(())
    }
    // Retire only this new private *metadata* witness after a known-unpublished
    // transaction or baseline publication. No old .revision file is touched.
    // Failure retains evidence; no pathname-only delete can erase a substitute.
    fn retire_metadata_upload_source_journal(&self,id:&str)->Result<()>{
        ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()),"invalid metadata upload witness identity");
        let raw:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{id}")],|r|r.get(0))?;
        ensure!(raw.len()<=64*1024,"metadata upload witness unexpectedly large");
        if let Ok(source)=serde_json::from_str::<transfer_intent::Source>(&raw){
            let journal=transfer_intent::Journal::open(&self.w,&self.db,false)?.context("shared source authority missing")?;
            let phase=journal.phase(&source)?;
            ensure!(matches!(phase,cloudsync_workspace_state::transfer_intent::TransferPhase::Projected|cloudsync_workspace_state::transfer_intent::TransferPhase::KnownUnpublished),
                "shared transfer source is not terminal");
            // This operation never created a source JSON. Even a newly
            // appearing same-name file is foreign evidence; do not delete it.
            return Ok(())
        }
        self.w.verify()?;let dir=self.w.state.join("wps-upload-source-v2");let p=dir.join(format!("{id}.json"));
        #[cfg(windows)]{
            use std::io::Read;use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_FLAG_OPEN_REPARSE_POINT};
            cloudsync_base::managed_local_security::private_dir(&dir)?;
            match fs::symlink_metadata(&p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into()),Ok(_)=>{}}
            let mut f=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
            cloudsync_base::managed_local_security::private_file_locked(&f)?;cloudsync_base::managed_local_security::locked_path_matches(&f,&p)?;
            ensure!(f.metadata()?.len()==raw.len() as u64,"metadata witness length differs");
            let mut bytes=Vec::new();(&mut f).take(raw.len() as u64+1).read_to_end(&mut bytes)?;
            ensure!(bytes==raw.as_bytes(),"metadata witness bytes differ");
            cloudsync_base::managed_local_security::delete_locked(&f)?;
        }
        #[cfg(unix)]{
            use std::{io::Read,os::unix::fs::MetadataExt};
            let md=match fs::symlink_metadata(&dir){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),md=>md?};
            ensure!(md.is_dir()&&md.mode()&0o077==0,"upload source journal not private");
            cloudsync_engine::owned_removal::remove_verified(&p,|f|{
                let mut bytes=Vec::new();f.take(raw.len() as u64+1).read_to_end(&mut bytes)?;
                ensure!(bytes==raw.as_bytes(),"metadata witness bytes differ");self.w.verify()
            })?;
        }
        Ok(())
    }
    /// A stop right after an upload was settled leaves its witness behind, and
    /// one witness blocks rebuilding a damaged index. Finish only the settled.
    fn retire_settled_upload_witnesses(&self)->Result<()>{
        let entries=match fs::read_dir(self.w.state.join("wps-upload-source-v2")){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),entries=>entries?};
        for entry in entries{
            let name=entry?.file_name();let Some(name)=name.to_str()else{continue};
            let Some(id)=name.strip_suffix(".removing").unwrap_or(name).strip_suffix(".json")else{continue};
            let settled:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)
                AND NOT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?2 AND (confirmed_id IS NULL OR confirmed_ver IS NULL))",
                params![format!("upload_source_v2_{id}"),id],|r|r.get(0))?;
            if settled{if let Err(e)=self.retire_metadata_upload_source_journal(id){eprintln!("WPS metadata witness retained: {e:#}");}}
        }
        Ok(())
    }
    fn discard_untransmitted_upload_revision(&self, r: &UploadRevision) {
        let Ok(tx) = self.db.unchecked_transaction() else {return};
        if !matches!(tx.execute(
            "DELETE FROM wps_upload_revision WHERE id=?1 AND hash=?2 AND size=?3 AND confirmed_id IS NULL AND confirmed_ver IS NULL",
            params![r.id, r.hash, r.size],
        ),Ok(1)) || UploadAttempt::forget(&tx,&r.id).is_err() || tx.commit().is_err() {return;}
        match metadata_only_upload_revision(&self.db,&r.id){
            Ok(true)=>{if let Err(e)=self.retire_metadata_upload_source_journal(&r.id){eprintln!("WPS metadata witness retained: {e:#}");}},
            // Missing v2 metadata does not prove a legacy archive is ours,
            // unpublished, replaceable, or unnecessary recovery evidence.
            // Never unlink a pathname based on that negative observation.
            Ok(false)=>{},
            Err(_)=>{} // uncertain storage class is never interpreted as a removable legacy archive
        }
    }
    fn confirm_upload_revision(&mut self,r:&UploadRevision,group_id:i64,file_id:i64,version:i64)->Result<()>{
        ensure!(file_id>0&&version>0,"invalid confirmed upload revision");
        let tx=self.db.transaction()?;
        let n=tx.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3 AND group_id=?4 AND hash=?5 AND size=?6 AND confirmed_id IS NULL AND confirmed_ver IS NULL",
            params![file_id,version,r.id,group_id,r.hash,r.size])?;
        ensure!(n==1,"upload revision confirmation lost");
        UploadAttempt::forget(&tx,&r.id)?;
        tx.commit()?;
        Ok(())
    }
    // Only reattach genuine confirmed history after a baseline-save interruption.
    // An observed equal-byte remote object is not evidence of the original upload
    // receipt. A pending row must stay unconfirmed until separately qualified
    // recovered-observation provenance is available; never silently re-upload.
    fn adopt_metadata_only_upload_revision(&self,path:&str,local:&Entry,remote:&RemoteNode)->Result<Option<UploadRevision>>{
        let mut st=self.db.prepare("SELECT r.id,m.value FROM wps_upload_revision r JOIN wps_meta m ON m.key='upload_source_v2_'||r.id WHERE r.path=?1 AND r.group_id=?2 AND r.parent_id=?3 AND r.remote_name=?4 AND r.hash=?5 AND r.size=?6 AND r.confirmed_id=?7 AND r.confirmed_ver=?8 ORDER BY r.id")?;
        let mut rows=st.query(params![path,remote.group_id,remote.parent_id,remote.remote_name,local.hash,local.size,remote.id,remote.fver])?;
        let Some(row)=rows.next()? else{return Ok(None)};
        let id:String=row.get(0)?;let raw:String=row.get(1)?;let receipt:serde_json::Value=serde_json::from_str(&raw)?;
        ensure!(rows.next()?.is_none(),"ambiguous metadata-only upload history");
        ensure!(receipt["metadata_only"]==true&&receipt["revision"]["id"]==id&&receipt["revision"]["hash"]==local.hash&&receipt["revision"]["size"]==local.size,
            "metadata-only upload receipt mismatch");
        let wire:Option<String>=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_wire_v2_{id}")],|r|r.get(0)).optional()?;
        let Some(wire)=wire else{return Ok(None)};let wire:serde_json::Value=serde_json::from_str(&wire)?;
        if wire["revision_id"]!=id||wire["file_id"]!=remote.id||wire["version"]!=remote.fver||wire["group"]!=remote.group_id||wire["parent"]!=remote.parent_id||wire["name"]!=remote.remote_name||
            wire["size"]!=remote.size||remote.fsha.is_empty()||!wire["sha1"].as_str().is_some_and(|sha|sha.eq_ignore_ascii_case(&remote.fsha)){return Ok(None)}
        Ok(Some(UploadRevision{id,hash:local.hash.clone(),size:local.size}))
    }
    fn adopt_observed_upload_revision(&self,path:&str,local:&Entry,remote:&RemoteNode)->Result<Option<UploadRevision>>{
        let row=confirmed_upload_history_id(&self.db,path,remote.group_id,remote.parent_id,&remote.remote_name,&local.hash,local.size,remote.id,remote.fver)?;
        let Some(id)=row else{return self.adopt_metadata_only_upload_revision(path,local,remote)};let r=UploadRevision{id,hash:local.hash.clone(),size:local.size};self.read_upload_revision(&r,&mut std::io::sink())?;
        Ok(Some(r))
    }
    // Local-only retained copies are outside selected remote roots and any normal
    // directory tree deletion. Existing unknown non-empty directories are never
    // taken over; the index records the actual directory identity.
    fn retained_upload_root(&self)->Result<PathBuf>{
        ensure!(!self.roots.iter().any(|root|root.display.eq_ignore_ascii_case(".cloudsync-retained")),"selected remote root collides with local retained upload directory");
        let dir=self.w.path(".cloudsync-retained")?;
        let prior:Option<String>=self.db.query_row("SELECT value FROM wps_meta WHERE key='upload_retained_identity'",[],|v|v.get(0)).optional()?;
        if !dir.exists(){ensure!(prior.is_none(),"retained upload directory missing; archive preserved");
            #[cfg(windows)] cloudsync_base::managed_local_security::create_private_in_workspace(&dir)?;
            #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&dir)?;}
            #[cfg(not(any(windows,unix)))] bail!("retained upload requires private local storage");
        }
        let md=fs::symlink_metadata(&dir)?;ensure!(md.is_dir()&&!md.file_type().is_symlink(),"retained upload directory unsafe");
        #[cfg(windows)] cloudsync_base::managed_local_security::private_dir(&dir)?;
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;ensure!(md.permissions().mode()&0o077==0,"retained upload directory not private");}
        let identity=model::file_key(&dir,&md);ensure!(!identity.is_empty(),"retained upload directory identity unavailable");
        if let Some(prior)=prior{ensure!(prior==identity,"retained upload directory replaced")}
        else{ensure!(fs::read_dir(&dir)?.next().is_none(),"unknown retained upload directory is not empty");self.db.execute("INSERT INTO wps_meta VALUES('upload_retained_identity',?1)",[&identity])?;}
        Ok(dir)
    }
    // A later remote revision cannot disprove concurrent last-writer-wins.
    // Publish the earlier acknowledged bytes as a deterministic no-clobber copy.
    fn preserve_upload_revision(&self,path:&str,base:&Baseline,remote:&BTreeMap<String,RemoteNode>,incoming_hash:Option<&str>,old:OldFile<'_>)->Result<()>{
        if let OldFile::Checked(own)=old{ensure!(*own==OwnVersion::NotAtStake,"the uploaded version is still at stake");}
        let Some(r)=base.upload_revision.as_ref()else{return Ok(())};if incoming_hash==Some(r.hash.as_str()){return Ok(())}
        let Some(next)=remote.get(path)else{return Ok(())};if matches_base_remote(base,next){return Ok(())}
        if incoming_hash.is_none()&&!base.fsha.is_empty()&&!next.fsha.is_empty()&&base.remote_size==next.size&&base.fsha.eq_ignore_ascii_case(&next.fsha){return Ok(())}
        let confirmed:Option<(i64,i64,i64,String,u64)>=self.db.query_row("SELECT group_id,confirmed_id,confirmed_ver,hash,size FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NOT NULL",[&r.id],|v|Ok((v.get(0)?,v.get(1)?,v.get(2)?,v.get(3)?,v.get(4)?))).optional()?;
        ensure!(confirmed.as_ref().is_some_and(|(g,id,v,h,n)|*g==base.group_id&&*id==base.remote_id&&*v<=base.fver&&h==&r.hash&&*n==r.size),"upload revision identity changed");
        let copy=retained_copy_path(path,&r.id)?;
        let dest=self.w.path(&copy)?;
        // Metadata-only uploads never had a durable payload copy. Existing
        // download/replacement callers expect the original path and identity
        // to remain until their own atomic publication. Never create an
        // additional backup, or even a new empty retained directory on HOLD.
        if metadata_only_upload_revision(&self.db,&r.id)?{
            if dest.exists(){
                // Existing retained bytes still require the actual registered
                // private root and exact original digest; a name is not proof.
                self.retained_upload_root()?;
                let current=self.w.inspect(&copy,None,true)?;
                ensure!(current.kind=="file"&&current.hash==r.hash&&current.size==r.size,"upload conflict destination occupied");return Ok(())
            }
            // `old` says why no uploaded version is lost here.
            return Ok(())
        }
        self.retained_upload_root()?;let dir=dest.parent().context("retained upload parent")?;fs::create_dir_all(dir)?;let dest=self.w.path(&copy)?;
        if dest.exists(){let current=self.w.inspect(&copy,None,true)?;ensure!(current.kind=="file"&&current.hash==r.hash&&current.size==r.size,"upload conflict destination occupied");return Ok(())}
        ensure!(!remote.contains_key(&copy),"upload conflict destination exists remotely; retain history");
        let mut t=tempfile::NamedTempFile::new_in(dest.parent().context("retained upload parent")?)?;
        self.read_upload_revision(r,&mut t)?;
        t.as_file().sync_all()?;
        #[cfg(windows)] cloudsync_base::managed_local_security::private_file(t.path())?;
        t.persist_noclobber(&dest).map_err(|e|anyhow!("publish retained upload conflict: {}",e.error))?;let after=self.w.inspect(&copy,None,true)?;ensure!(after.kind=="file"&&after.hash==r.hash&&after.size==r.size,"retained upload verification failed");Self::activity(&copy,"conflict",cloudsync_base::sync_protocol::ItemKind::File,r.size);if self.provider.is_some(){super::explorer_progress::terminal_feedback(&dest,cloudsync_base::platform::FileFeedback::Conflict);}Ok(())
    }

    // Seed-only acceptance cannot adopt an existing same-name object after a
    // missing response. The ordinary path remains unchanged.
    fn seed_only_confirm_uploaded(&self,group:i64,parent:i64,name:&str,committed:Option<&wps365_sdk::client::CommitIdentityHint>,
        logical_hash:&str,size:u64,sha1:&str)->Result<WpsFile>{
        let committed=committed.context("saved-seed upload response identity unavailable; retain unconfirmed revision")?;
        validate_observed_commit_hint(committed,group,parent,name,size,sha1)?;
        let scope=self.seed_only_scope.as_ref().context("saved-seed scope unavailable")?;
        let expected=SeedOnlyScope::new_with_storage_policy(name.to_owned(),Some(committed.file_id),Some(committed.version),None,scope.approved_authorities.clone(),scope.allow_provider_signed_storage)?;
        let selected=self.roots.first().context("saved-seed selected root unavailable")?;
        let (observed,files)=expected.observe(&self.client,group,parent)?;
        seed_only_require_same_root(selected,&observed)?;
        let current=files.into_iter().next().context("saved-seed upload current identity unavailable")?;
        ensure!(current.fsize>=0&&current.fsize as u64==size,"saved-seed upload current size mismatch");
        if !current.fsha.is_empty(){
            ensure!(current.fsha.eq_ignore_ascii_case(sha1),"saved-seed upload current checksum mismatch");
        }else{
            let downloaded=self.client.observe_seed_only_exact(group,current.id,size,None)?;
            ensure!(downloaded.size==size&&downloaded.stored_size==size&&downloaded.hash==logical_hash&&
                downloaded.stored_sha1.eq_ignore_ascii_case(sha1),"saved-seed actual upload readback bytes differ");
            let (observed,files)=expected.observe(&self.client,group,parent)?;
            seed_only_require_same_root(selected,&observed)?;
            let after=files.first().context("saved-seed upload identity changed after readback")?;
            ensure!(after.fsize==current.fsize&&after.mtime==current.mtime&&
                (after.fsha.is_empty()||after.fsha.eq_ignore_ascii_case(sha1)),"saved-seed upload changed during readback");
        }
        Ok(current)
    }
    fn confirm_ordinary_stable_upload(&self,group:i64,parent:i64,name:&str,existing:Option<&RemoteNode>,hint:&wps365_sdk::client::CommitIdentityHint,stored_size:u64,stored_sha1:&str,source_path:&Path,local:&Entry,revision:&UploadRevision)->Result<(WpsFile,Option<OrdinaryCommitReadLease>)>{
        ensure!(self.client.ordinary_commit_metadata_supported(),"ordinary stable commit metadata unavailable");
        validate_observed_commit_hint(hint,group,parent,name,stored_size,stored_sha1)?;
        let expected=existing.map(|n|(n.id,n.fver));
        if let Some((id,version))=expected {
            if id!=hint.file_id {return Err(MetadataMismatch("update-id").into());}
            if version<=0 || hint.version<=version {return Err(MetadataMismatch("update-version").into());}
        }
        UploadAttempt::track_receipt(&self.db,revision,&local.file_key,hint,stored_sha1,true)?;
        let mut attempt=0u32;
        // One deadline covers all GETs, pagination and backoff. Never replay
        // an upload when the provider has already returned an identity.
        let deadline=Instant::now()+Duration::from_secs(30);
        let (current,needs_readback)=loop{
            let remaining=deadline.saturating_duration_since(Instant::now());
            let observed=self.client.observe_upload_metadata_at_version_with_parent_checksum_exact(
                group,parent,hint.file_id,hint.version,remaining)
                .map_err(|error|if error.is::<wps365_sdk::client::CommitMetadataVersionMismatch>(){
                    MetadataMismatch("version").into()
                }else{error});
            match observed.and_then(|(meta,listing_sha)|{
                let rb=current_upload_metadata_matches(hint,&meta,group,parent,name,stored_size,stored_sha1,expected)?;
                if let Some(sha)=listing_sha.as_deref(){
                    ensure!(sha.eq_ignore_ascii_case(stored_sha1),"WPS positive upload listing checksum differs");
                }
                Ok((meta,rb||listing_sha.is_none()))
            }){
                Ok(result)=>break result,
                Err(error)=>{
                    attempt+=1;
                    let delay=Duration::from_millis(200*u64::from(attempt.min(4)));
                    if attempt>=8 || deadline.saturating_duration_since(Instant::now())<=delay {
                        return Err(error);
                    }
                    cloudsync_transfer_io::sleep(delay);
                }
            }
        };
        if needs_readback && !metadata_only_upload_revision(&self.db,&revision.id)? {
            UploadAttempt::track_receipt(&self.db,revision,&local.file_key,hint,stored_sha1,false)?;
        }
        self.verify_ordinary_upload_bytes(current,needs_readback,None,stored_size,stored_sha1,source_path,local,revision)
    }

    fn verify_ordinary_upload_bytes(&self,mut current:wps365_sdk::client::CommitMetadataObservation,
        needs_readback:bool,pending_prior:Option<(i64,i64,i64)>,stored_size:u64,stored_sha1:&str,source_path:&Path,
        local:&Entry,revision:&UploadRevision)->Result<(WpsFile,Option<OrdinaryCommitReadLease>)>{
        let metadata_readback=needs_readback&&metadata_only_upload_revision(&self.db,&revision.id)?;
        if metadata_readback {
            // Existing exact-version comparison streams the remote object to
            // an in-memory digest sink, not another local full-file copy.
            ensure!(stored_size==revision.size&&!self.client.transform_active()&&self.client.current_version_matches_bytes(&current,stored_size,&revision.hash,stored_sha1)?,
                "WPS metadata-only upload independent content readback unavailable or differs; preserve pending");
        }
        let held=if needs_readback&&!metadata_readback {
            #[cfg(windows)]{
                // This fallback proves current bytes only. Read exactly the
                // preserved immutable legacy extent to a digest sink; no hydration
                // or additional local payload is needed.
                ensure!(!self.client.transform_active()&&stored_size==revision.size,
                    "ordinary held readback scope unavailable; preserve pending");
                self.w.verify()?;
                let archive_dir=self.w.state.join("wps-upload-history-v1");
                let archive_parent=ordinary_commit_hold_directory(&archive_dir,true)?;
                ensure!(revision.id.len()==32&&revision.id.bytes().all(|b|b.is_ascii_hexdigit()),"ordinary commit archive identity invalid");
                let archive_path=archive_dir.join(format!("{}.revision",revision.id));
                let archive_file=cloudsync_base::managed_local_security::private_archive_io(&archive_path)?;
                let archive_id=seed_only_source_identity(&archive_file)?.1;
                let archive=recovery_exclusive(&archive_file,revision.size)?;
                ensure!(archive.size==revision.size&&archive.blake3==revision.hash&&archive.sha1.eq_ignore_ascii_case(stored_sha1),
                    "ordinary commit held archive/original mismatch");
                let mut lease_opt=if self.provider.is_none() || pending_prior.is_some() {
                    ensure!(local.size==revision.size&&local.hash==revision.hash,
                        "ordinary held readback scope unavailable; preserve pending");
                    let (provider_source,local_parent,mut local_file,local_id)=
                        if let Some(prior)=pending_prior.filter(|_|self.provider.is_some()) {
                            let (source,parent,file,id)=upload_confirmation::ProviderSource::open(&self.w,source_path,local,prior)?;
                            (Some(source),parent,file,id)
                        }else{
                            let source_parent=source_path.parent().context("ordinary commit original parent")?;
                            let parent=ordinary_commit_hold_directory(source_parent,false)?;
                            let (file,id)=seed_only_open_original(source_path,local)?;
                            (None,parent,file,id)
                        };
                    ensure!(recovery_logical_bytes(&local_file,revision.size)?==(archive.size,archive.blake3.clone())&&archive_id!=local_id,
                        "ordinary commit held archive/original mismatch");
                    let mut lease=OrdinaryCommitReadLease{provider_source,local_path:source_path.to_owned(),local_parent,local_file,local_id,archive_path:archive_path.clone(),archive_parent,archive_file,archive_id,expected:archive.clone()};
                    lease.verify()?;
                    Some(lease)
                }else{
                    // In Files On-Demand mode verify against the immutable private
                    // staging archive without opening or hydrating the placeholder.
                    None
                };
                // The legacy archive already contains the immutable bytes.
                // This is only a remote-version proof, not a materialization
                // request. Keep every existing archive/owner/lease check but
                // consume the actual signed response into an exact digest sink.
                // The SDK brackets the full read with the same metadata and
                // checks byte extent, transport EOF, SHA1 and BLAKE3.
                ensure!(self.client.current_version_matches_bytes(&current,stored_size,&archive.blake3,stored_sha1)?,
                    "ordinary commit readback bytes differ");
                self.w.verify()?;
                if let Some(lease)=lease_opt.as_mut(){lease.verify()?;}
                lease_opt
            }
            #[cfg(not(windows))]{bail!("ordinary held readback unavailable; preserve pending")}
        }else{None};
        // Every field used by the baseline is directly observed, not request
        // defaulted. Missing provider checksum stays missing even after GET.
        let file=WpsFile{id:current.file_id,fver:current.version,groupid:current.group_id,
            parentid:current.parent_id.context("ordinary metadata parent absent")?,
            fname:current.name.context("ordinary metadata name absent")?,
            fsize:i64::try_from(current.size.context("ordinary metadata size absent")?)?,
            ftype:current.kind.context("ordinary metadata type absent")?,
            mtime:current.mtime.context("ordinary metadata mtime absent")?,
            fsha:current.sha1.unwrap_or_default(),deleted:current.deleted.context("ordinary metadata delete evidence absent")?,..WpsFile::default()};
        Ok((file,held))
    }

    fn find_uploaded(&self, group_id: i64, parent_id: i64, name: &str, existing: Option<&RemoteNode>, committed: Option<&WpsFile>, expected_size: u64, expected_sha1: &str, reads_back: bool) -> Result<WpsFile> {
        let committed=Some(committed.context("ordinary upload response identity unavailable; preserve pending revision")?);
        let sha_matches = |a: &str, b: &str| -> bool { a.is_empty() || b.is_empty() || a.eq_ignore_ascii_case(b) };
        if let Some(committed) = committed {
            ensure!(committed.id>0&&committed.fver>0,"ordinary upload response id/version unavailable; preserve pending revision");
            ensure!(committed.fname == name, "WPS commit returned unexpected name {:?} for {name}", committed.fname);
            ensure!(committed.parentid == 0 || committed.parentid == parent_id, "WPS commit returned unexpected parent {} for {name}", committed.parentid);
            ensure!(committed.groupid == 0 || committed.groupid == group_id, "WPS commit returned unexpected group {} for {name}", committed.groupid);
            ensure!(committed.fsize.max(0) as u64 == expected_size, "WPS commit returned size {} for {name}, expected {expected_size}", committed.fsize);
            ensure!(sha_matches(&committed.fsha, expected_sha1), "WPS commit returned checksum {:?} for {name}, expected {expected_sha1}", committed.fsha);
            if let Some(existing) = existing {
                ensure!(
                    update_version_confirmed(existing, committed, expected_size, expected_sha1),
                    "ordinary update response identity or version not advanced; preserve pending revision"
                );
            }
        }
        let mut last = Vec::new();
        for attempt in 0..12 {
            last = self.client.list_children(group_id, parent_id)?;
            let matches: Vec<WpsFile> = last.iter().filter(|f| f.fname == name).cloned().collect();
            let candidate = if let (Some(committed),[observed])=(committed,matches.as_slice()){
                (observed.id==committed.id&&observed.fver==committed.fver&&observed.fsize==committed.fsize&&
                    observed.groupid==group_id&&observed.parentid==parent_id&&observed.ftype=="file"&&!observed.deleted&&
                    // The checksum often follows a moment later, which saves the download.
                    (observed.fsha.is_empty()&&reads_back&&attempt>=2||
                        observed.fsha.len()==40&&observed.fsha.bytes().all(|b|b.is_ascii_hexdigit())&&observed.fsha.eq_ignore_ascii_case(expected_sha1))&&
                    sha_matches(&observed.fsha,&committed.fsha)).then(||observed.clone())
            }else{None};
            if let Some(file) = candidate {
                let size_matches = file.fsize.max(0) as u64 == expected_size;
                let checksum_matches = sha_matches(&file.fsha, expected_sha1);
                if size_matches && checksum_matches {
                    return Ok(file);
                }
            }
            if attempt < 11 {
                let pause=Duration::from_millis(250 * (attempt as u64 + 1).min(4));
                #[cfg(feature="owned-wps-loopback-fixture")]
                let pause=pause/50;
                cloudsync_transfer_io::sleep(pause);
            }
        }
        bail!("ordinary upload response not confirmed by current scoped listing; preserve pending revision");
    }

    /// A missing provider checksum is not a successful receipt. Fetch through
    /// the authorized ordinary SDK logical observation without staging, compare full
    /// logical bytes, and reobserve the exact same remote file/version before
    /// the local journal can confirm. This is evidence of observed content,
    /// NOT proof of CAS/ownership; external writers remain uncoordinated.
    fn verify_ambiguous_upload(&self,group:i64,parent:i64,path:&str,name:&str,file:&WpsFile,logical_hash:&str,logical_size:u64,stored_size:u64,stored_sha1:&str)->Result<()>{
        let sha_valid=|s:&str|s.len()==40&&s.bytes().all(|b|b.is_ascii_hexdigit());
        ensure!(file.id>0&&file.fver>0&&file.fsize>=0&&(file.fsize as u64)==stored_size,"invalid observed upload revision");
        if sha_valid(&file.fsha)&&sha_valid(stored_sha1){
            ensure!(file.fsha.eq_ignore_ascii_case(stored_sha1),"observed upload checksum mismatch");
            return Ok(())
        }
        // Full verification is needed only without the normal provider
        // checksum; avoid doubling every ordinary upload's network transfer.
        let downloaded=self.client.observe_logical_b3_for_path(group,file.id,path)?;
        ensure!(downloaded.group_id==group&&downloaded.file_id==file.id&&downloaded.version==file.fver,
            "unconfirmed upload observation revision changed");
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

    /// The planned ordinary local object must still be both the prior
    /// recorded identity and the active pathname identity. No pathname unlink
    /// is performed: the same exclusive file handle supplies bytes and disposition.
    fn remove_verified_ordinary_local(&self,path:&str,prior:&Baseline,expected:&Entry)->Result<()> {
        ensure!(prior.kind=="file"&&expected.kind=="file"&&!prior.local_file_key.is_empty()&&
            prior.local_file_key==expected.file_key&&prior.local_matches(expected),"WPS local deletion prior identity unavailable or changed; file retained");
        #[cfg(windows)]
        {
            if self.provider.is_some() {
                let target = self.w.path(path)?;
                if cloud::is_resident_placeholder(&target) {
                    let _ = cloud::revert_resident_exact(&target, expected)?;
                }
            }
            remove_ordinary_local_held(&self.w,path,expected,||self.client.check_bound_sync_session())
        }
        #[cfg(not(windows))]
        {
            let _=path;
            bail!("WPS local deletion requires supported held-file disposition; file retained")
        }
    }

    /// Strict physical-tree observation for an interim destructive-action
    /// hold. An excluded/hidden/unmapped child is never permission to move or
    /// remove it. A successful observation still does NOT hold native handles.
    fn verify_local_subtree(&self, path: &str, local: &BTreeMap<String, Entry>) -> Result<()> {
        let rules=Rules::read(&self.w.state)?;
        let dest=self.w.path(path)?;
        verify_wps_selected_local_tree(&self.w.root,&dest,path,local,
            |name|self.is_synced_path(&rules,name),
            |name|self.w.inspect(name,None,true))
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
                let mut base = Baseline::dir(node.group_id, node.id, node.parent_id, &node.remote_name, node.mtime, node.fver);
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        base.local_mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default();
                        base.local_file_key = model::file_key(&path, &meta);
                    }
                }
                self.save_baseline(&node.path, &base)?;
                self.baseline.insert(node.path.clone(), base);
            } else {
                self.apply_download(&node.path, remote, None)?;
            }
        }
        Ok(())
    }

    fn apply_download(&mut self, path: &str, remote: &BTreeMap<String, RemoteNode>, expected_local: Option<&Entry>) -> Result<()> {
        let mut ignored_feedback=None;
        self.apply_download_with_progress(path,remote,expected_local,None,&mut ignored_feedback,false,None)
    }

    #[cfg(windows)]
    fn require_native_replacement_path_clear(&self,path:&str)->Result<()>{
        self.require_retained_path_clear(path)?;
        if let Some(conn)=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,false)?{
            let scope:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
            cloudsync_base::native_replacement_journal::ReplacementJournal::require_path_clear_existing(&conn,&scope,path)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    fn require_native_replacement_path_clear(&self,path:&str)->Result<()>{self.require_retained_path_clear(path)}

    fn native_replacement_rename_clear(&self,old:&str,new:&str)->Result<bool>{
        if self.retained_path_pending(old)||self.retained_path_pending(new){return Ok(false)}
        #[cfg(windows)]
        for path in [old,new]{
            match self.require_native_replacement_path_clear(path){
                Ok(())=>{},
                Err(e) if e.is::<cloudsync_base::native_replacement_journal::PendingReplacementOverlap>()=>{
                    // An overlapping durable replacement is not a foreign hard-link report.
                    cloudsync_base::sync_protocol::emit_sync_deferred(&[]);return Ok(false)
                }
                Err(e)=>return Err(e),
            }
        }
        #[cfg(not(windows))]
        let _=(old,new);
        Ok(true)
    }

    /// Existing ordinary Windows destination: acquire the common journal
    /// reservation before creating a private candidate, bind native identity
    /// before GET, and decode once into the very same final file. No WPS
    /// private intermediate or provider-specific replacement transaction.
    #[cfg(windows)]
    fn apply_owned_existing_download(&mut self,path:&str,node:&RemoteNode,expected:&Entry,
        remote:&BTreeMap<String,RemoteNode>,progress:Option<&TransferProgress>)->Result<()>{
        use cloudsync_base::native_replacement::{NativeReplacementReservation};
        use cloudsync_base::native_replacement_journal::ReplacementJournal;
        self.require_native_replacement_path_clear(path)?;
        super::local_replace_guard::require_clear(&self.db)?;
        self.ensure_local_unchanged(path,Some(expected))?;
        let dest=self.w.path(path)?;
        require_ordinary_download_destination(&dest,expected)?;
        let scope:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        let transform:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0))?;
        let prior:Option<String>=self.db.query_row("SELECT data FROM wps_base WHERE path=?1 COLLATE BINARY",[path],|r|r.get(0)).optional()?;
        let prior_parsed=prior.as_ref().map(|raw|serde_json::from_str::<Baseline>(raw)).transpose()?;
        ensure!(prior_parsed.as_ref()==self.baseline.get(path),"replacement baseline authority differs");
        let prefix=format!("{path}/");let upper=format!("{path}0");
        ensure!(!self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_base WHERE path>=?1 AND path<?2 AND substr(path,1,length(?1)) COLLATE BINARY=?1)",params![prefix,upper],|r|r.get::<_,bool>(0))?,
            "replacement file baseline contains child rows");
        let client=self.client.clone();
        let exact=client.exact_download_supported();
        let observe=||{
            if exact{client.observe_download_metadata_exact(node.group_id,node.id)}
            else{client.observe_configured_download_metadata(node.group_id,node.parent_id,node.id)}
        };
        let observed=observe()?;
        ensure!(observed.group_id==node.group_id&&observed.file_id==node.id&&observed.version==node.fver
            &&observed.parent_id==Some(node.parent_id)&&observed.name.as_deref()==Some(node.remote_name.as_str())
            &&observed.size==Some(node.size)&&observed.kind.as_deref()==Some("file")&&observed.deleted==Some(false)
            &&observed.mtime==Some(node.mtime)
            &&(observed.sha1.as_deref().unwrap_or("").eq_ignore_ascii_case(&node.fsha)
                ||(node.fsha.is_empty()&&observed.sha1.as_deref().is_some_and(|sha|sha.len()==40&&sha.bytes().all(|c|c.is_ascii_hexdigit())))),
            "replacement exact remote revision differs from selected listing");
        // A missing listing checksum is not a contradictory checksum. A
        // positively qualified exact metadata revision can supply it; retain
        // that proof for the native reservation, actual wire check and baseline.
        let mut qualified_node=node.clone();
        if node.fsha.is_empty(){
            if let Some(sha)=observed.sha1.as_deref().filter(|sha|!sha.is_empty()){
                qualified_node.fsha=sha.to_ascii_lowercase();
                // An omission alone can make the planner schedule a download
                // of an unchanged file. No remote body or native replacement
                // is needed when actual metadata independently confirms the
                // prior stored digest and the exact local inode remains.
                if prior_parsed.as_ref().is_some_and(|base|matches_base_remote(base,&qualified_node)
                    &&base.parent_id==node.parent_id&&base.remote_name==node.remote_name
                    &&base.local_matches(expected)&&!expected.file_key.is_empty()&&base.local_file_key==expected.file_key){
                    self.ensure_local_unchanged(path,Some(expected))?;
                    self.w.verify()?;self.client.check_bound_sync_session()?;
                    return Ok(());
                }
            }
        }
        let node=&qualified_node;
        let basis=serde_json::json!({"backend":"wps","group":node.group_id,"parent":node.parent_id,"id":node.id,
            "version":node.fver,"stored_size":node.size,"stored_sha1":node.fsha,"name":node.remote_name,
            "mtime":node.mtime,"prior":prior,"transform":transform});
        let own=self.own_version_at_stake(path,expected,node)?;
        let op=format!("{}{}",model::new_id(),model::new_id());let history=model::new_id();
        let conn=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,true)?.context("replacement shared state authority unavailable")?;
        let mut journal=ReplacementJournal::open(conn,&scope)?;
        let w=&self.w;
        let authority=||{w.verify()?;client.check_bound_sync_session()};
        let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,path,&history,expected,basis,&authority)?;
        // Check ordinary capacity before durable reservation/CreateNew; a
        // positively known preflight failure must not orphan a stage.
        let cap=fs2::available_space(dest.parent().context("replacement parent missing")?)?
            .checked_sub(64*1024*1024).context("replacement final disk reserve unavailable")?;
        reservation.reserve_name(&mut journal)?;
        let(file,bound,stage)=reservation.create_candidate(&mut journal,&authority)?;
        let recorded_codec=self.baseline.get(path).and_then(|b|b.stored_codec.as_deref());
        let verify=|p:&Path,f:&fs::File|reservation.verify_private_candidate(&bound,p,f,&authority);
        let mut stage_owner=Some(cloudsync_base::owned_native_final_stage::NativeOwnedFinalStage::bind_created(file,stage.clone(),cap,&verify)?);
        let discard=stage_owner.as_ref().context("replacement stage owner missing")?.discard_witness();
        let download=if exact{
            client.download_owned_b3_exact_for_path(&observed,path,recorded_codec,Duration::from_secs(86400),
                |_|stage_owner.take().context("replacement stage owner already consumed"),progress)
        }else{
            // A custom endpoint cannot claim the official signed-version
            // readback route. The complete configured listing + metadata
            // supplied a protocol digest: verify exactly that stored byte
            // stream and decode into the existing common owned candidate.
            client.download_owned_b3_for_path(node.group_id,node.id,path,recorded_codec,Some(node.size),observed.sha1.as_deref(),
                |_|stage_owner.take().context("replacement stage owner already consumed"),progress)
        };
        let owned=match download{
            Ok(value)=>value,
            Err(error)=>{
                if let Some(owner)=stage_owner.take(){
                    // GET failed before the SDK consumed the actual candidate.
                    cloudsync_transfer_io::owned_final_stage::OwnedFinalStage::discard(owner)?;
                }
                // SDK explicit owner abort sets witness only on actual exact
                // native disposition; unknown failure retains candidate and
                // scoped pending evidence. Never infer from an HTTP error.
                if let Err(unknown)=reservation.abandon_bound_unpublished(&mut journal,&bound,&discard,&authority){
                    return Err(error.context(format!("replacement candidate retained: {unknown:#}")))
                }
                return Err(error)
            }
        };
        let receipt=owned.receipt.clone();
        if let Err(stopped)=stop_here(-1){drop(owned.into_stage()?);return Err(stopped)}
        let checked=(||->Result<()>{
        Self::verify_listed_payload(path,node,receipt.stored_size,&receipt.stored_sha1)?;
        if receipt.codec=="plain"{
            use std::io::Read;
            let mut reader=cloudsync_transfer_io::owned_final_stage::OwnedFinalStage::readback(owned.stage()?)?;
            let mut magic=[0u8;8];let mut got=0usize;
            while got<magic.len(){let n=reader.read(&mut magic[got..])?;if n==0{break}got+=n;}
            ensure!(got!=magic.len()||&magic!=wps365_sdk::transform::CRYPT_MAGIC,"encrypted replacement needs a decryption key");
        }
        if let Some(base)=self.baseline.get(path){
            if own==OwnVersion::NotAtStake{self.preserve_upload_revision(path,base,remote,Some(&receipt.hash),OldFile::Checked(&own))?;}
            else{
                // The journal owns the actual old file and keeps it, so there
                // is no second copy of its content.
                reservation.prove_bound_old_retention(&journal,&bound,expected.size,&expected.hash,&expected.file_key,&authority)?;
            }
        }
        self.ensure_local_unchanged(path,Some(expected))?;
        ensure!(observe()?==observed,"replacement remote revision changed before publication");
        Ok(())
        })();
        if let Err(error)=checked{
            owned.abort().context("replacement known-unpublished discard failed; retained")?;
            reservation.abandon_bound_unpublished(&mut journal,&bound,&discard,&authority)?;
            return Err(error)
        }
        let(file,_,_)=owned.into_stage()?.into_held()?;
        let row=if receipt.hash==expected.hash{None}else{
            self.begin_replaced_version(path,expected,&own,&format!("{}/{}",model::WORK,reservation.history_leaf()),node,
                Some((reservation.op(),reservation.retained_old_native(expected)?)))?};
        // The codec belongs to the sealed intent: a restart needs it for the baseline.
        let intent=reservation.seal_download_candidate(&mut journal,&bound,&file,&receipt.hash,receipt.size,
            receipt.stored_size,receipt.codec,&authority)?;
        drop(file);
        stop_here(0)?;
        let native=intent.recover(&mut journal,&authority,&mut |phase|stop_here(phase as i64))?;
        stop_here(7)?;
        let local=intent.verify_visible_entry(&native,w,&authority)?;
        self.project_native_replacement(&mut journal,reservation.op(),&intent,&native,node,local.clone(),receipt.codec,prior.as_deref(),true)?;
        if let Some(row)=row{self.finish_replaced_version(row,RetainedCompletion::Native(&native))?;}
        if self.provider.is_some()&&Self::placeholder_eligible(path){
            if receipt.codec=="plain"&&self.placeholder_identity(path,node).is_some_and(|id|id.size==local.size){
                let mut mark=false;let _=self.mark_observed_file(path,&local,node,&mut mark);
            }else{let _=cloud::mark_resident_synced(&dest,&local);}
        }
        Self::activity(path,"downloaded",cloudsync_base::sync_protocol::ItemKind::File,receipt.size);Ok(())
    }

    /// Saved-seed has its own prequalified existing parent and verified
    /// upload baseline. Decode into the one native final candidate, then
    /// retain that same held handle through no-clobber rename and baseline.
    #[cfg(windows)]
    fn apply_seed_only_owned_download(&mut self,path:&str,node:&RemoteNode,
        progress:Option<&TransferProgress>,parent:fs::File)->Result<()>{
        ensure!(self.seed_only_scope.is_some()&&Self::placeholder_eligible(path),
            "saved-seed ordinary download qualification unavailable");
        let dest=self.w.path(path)?;
        let dir=dest.parent().context("saved-seed download parent unavailable")?;
        seed_only_verify_parent(&parent,dir,false)?;
        ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
            "saved-seed destination not known absent");
        self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::DownloadRequest;
        self.seed_only_diag_revision=SeedOnlyRevisionObservation::ExistingConfirmed;
        let owner=|stage:&Path,file:&fs::File|->Result<()>{
            seed_only_verify_parent(&parent,dir,false)?;
            ensure!(stage.parent()==Some(dir),"saved-seed final candidate outside held parent");
            seed_only_held_path_matches(file,stage)
        };
        let owned=self.client.download_seed_only_owned_exact(node.group_id,node.id,node.size,|cap|{
            seed_only_verify_parent(&parent,dir,false)?;
            let stage=dir.join(format!(".cloudsync-download-{}",cloudsync_base::model::new_id()));
            // Same storage ACL policy as previous saved-seed publication.
            // Native create-new non-delete-on-close; no second payload.
            let file=cloudsync_base::managed_local_security::open_move_io(&stage,true)?;
            cloudsync_base::owned_native_final_stage::NativeOwnedFinalStage::bind_created(file,stage,cap,&owner)
        },progress)?;
        let receipt=owned.receipt.clone();
        let checked=(||->Result<()>{
            Self::verify_listed_payload(path,node,receipt.stored_size,&receipt.stored_sha1)?;
            ensure!(receipt.codec=="plain","saved-seed download unexpectedly transformed");
            let base=self.baseline.get(path).context("saved-seed prior upload baseline unavailable")?;
            ensure!(base.hash==receipt.hash&&base.size==receipt.size&&base.upload_revision.is_some(),
                "saved-seed downloaded bytes differ from verified upload");
            let current=self.seed_only_snapshot()?;
            let now=current.get(path).context("saved-seed remote item changed")?;
            ensure!(now.id==node.id&&now.fver==node.fver&&now.group_id==node.group_id&&now.parent_id==node.parent_id
                &&now.size==node.size&&now.fsha==node.fsha,"saved-seed remote download identity changed");
            self.ensure_local_unchanged(path,None)?;
            seed_only_verify_parent(&parent,dir,false)?;
            Ok(())
        })();
        if let Err(error)=checked{
            owned.abort().context("saved-seed unpublished candidate cleanup uncertain; retain")?;
            return Err(error)
        }
        self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::DownloadPublication;
        let (file,stage,physical)=owned.into_stage()?.into_held()?;
        // SDK has already performed complete native readback. The same handle
        // remains exclusive. A late creator is never overwritten or removed.
        seed_only_verify_parent(&parent,dir,false)?;
        seed_only_held_path_matches(&file,&stage)?;
        ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
            "saved-seed download target appeared; retain candidate");
        cloudsync_base::managed_local_security::rename_locked(&file,&dest)?;
        seed_only_held_path_matches(&file,&dest)?;
        let mut held=SeedOnlyHeldDownload{file,_parent:parent,path:dest.clone(),physical};
        let local=held.entry(&dest,&receipt.hash,receipt.size)?;
        ensure!(local.kind=="file"&&local.hash==receipt.hash&&local.size==receipt.size,
            "saved-seed native final content failed verification");
        let mut base=Baseline::from_parts(&local,&node.as_file(),node.parent_id);
        base.stored_codec=Some("plain".into());
        if let Some(old)=self.baseline.get(path){
            if old.remote_id==node.id&&old.group_id==node.group_id&&old.upload_revision.as_ref()
                .is_some_and(|r|r.hash==local.hash&&r.size==local.size){
                base.upload_revision=old.upload_revision.clone();
            }
        }
        ensure!(base.upload_revision.is_some(),"saved-seed download cannot adopt an unconfirmed upload revision");
        self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::DownloadBaseline;
        let current=held.entry(&dest,&receipt.hash,receipt.size)?;
        ensure!(current.file_key==local.file_key&&current.modified==local.modified,"saved-seed held baseline changed");
        replace_baseline_tree_atomic(&mut self.db,&mut self.baseline,path,base)?;
        let _=cloudsync_base::storage_transforms::DiscoveredCodecs::remove(&self.w.state,path);
        self.discovered_codecs.remove(&path.replace('\\',"/").to_lowercase());
        self.seed_only_download_held=Some(held);
        self.seed_only_download_witness=Some((receipt.size,receipt.hash));
        Self::activity(path,"downloaded",cloudsync_base::sync_protocol::ItemKind::File,receipt.size);
        Ok(())
    }

    fn apply_download_with_progress(&mut self,path:&str,remote:&BTreeMap<String,RemoteNode>,expected_local:Option<&Entry>,progress:Option<&TransferProgress>,created_feedback_id:&mut Option<String>,reviewed:bool,prefetched:Option<(wps365_sdk::B3Download,&'static str)>)->Result<()>{
        *created_feedback_id=None;
        let node = self.resolve_remote_node(remote, path, "file")?;
        let seed_only=self.seed_only_scope.is_some();
        if !seed_only{
            self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;
        }
        if seed_only{
            ensure!(expected_local.is_none()&&Self::placeholder_eligible(path),"saved-seed download requires an absent ordinary item");
        }
        self.ensure_local_unchanged(path, expected_local)?;
        if let Some(expected)=expected_local{
            #[cfg(windows)]
            if !seed_only && self.provider.is_some() {
                let target=self.w.path(path)?;
                if cloud::is_resident_placeholder(&target) {
                    let _ = cloud::revert_resident_exact(&target, expected)?;
                }
            }
            require_ordinary_download_destination(&self.w.path(path)?,expected)?;
        }
        if !seed_only{
            if let Some(parent) = self.w.path(path)?.parent() {
                fs::create_dir_all(parent)?;
            }
        }
        #[cfg(windows)]
        let seed_parent_lease=if seed_only{
            let dest=self.w.path(path)?;
            let parent=dest.parent().context("saved-seed download parent unavailable")?;
            Some(self.seed_only_owner.as_ref().context("saved-seed owner unavailable")?.hold_seed_only_child_directory(parent)?)
        }else{None};
        #[cfg(windows)]
        if seed_only{
            ensure!(prefetched.is_none()&&!reviewed,"invalid saved-seed prefetched/conflict transfer");
            return self.apply_seed_only_owned_download(path,&node,progress,
                seed_parent_lease.context("saved-seed held download parent unavailable")?)
        }
        // All existing ordinary Windows replacements use the shared owned
        // candidate. A configured custom WPS address requires corroborated
        // exact metadata/listing + stored digest; never fall back to copying
        // a complete intermediate file when that authority cannot be proved.
        #[cfg(windows)]
        if !seed_only&&!(reviewed&&self.provider.is_some()){
            if let Some(expected)=expected_local{
                ensure!(prefetched.is_none(),"existing replacement cannot consume an intermediate download");
                return self.apply_owned_existing_download(path,&node,expected,remote,progress)
            }
        }
        let own=match expected_local{
            Some(expected) if !seed_only=>self.own_version_at_stake(path,expected,&node)?,
            _=>OwnVersion::NotAtStake,
        };
        own.require_supported_replacement()?;
        let mut replaced_row=None;
        let (download, decoded_codec)=if let Some((committed, codec))=prefetched{
            ensure!(!seed_only && !reviewed,"invalid prefetched WPS transfer");
            (committed, codec)
        }else if seed_only{
            // The Windows qualified single-final-stage branch returned above.
            // No legacy fallback may create an intermediate payload.
            bail!("saved-seed download requires the supported native owned final stage")
        }else{
            let recorded_codec = self.baseline.get(path).and_then(|b| b.stored_codec.as_deref());
            match transfers::fetch_with_codec(&self.client,&node,path,recorded_codec,&self.w.work,progress) {
                Ok((dl, "plain")) => {
                    if cloudsync_base::storage_transforms::file_has_rclone_crypt_magic(dl.file.path()) {
                        let lp = self.w.path(path).ok();
                        cloudsync_base::storage_transforms::report_decrypt_error(
                            lp.as_deref(),
                            path,
                            cloudsync_base::storage_transforms::DecryptFailureKind::MissingKey,
                            false,
                        );
                        bail!("encrypted WPS file {path} requires decryption key");
                    }
                    (dl, "plain")
                }
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(kind) = cloudsync_base::storage_transforms::classify_decrypt_failure(&err) {
                        let lp = self.w.path(path).ok();
                        cloudsync_base::storage_transforms::report_decrypt_error(lp.as_deref(), path, kind, false);
                    }
                    return Err(err);
                }
            }
        };
        Self::verify_listed_download(path, &node, &download)?;
        if reviewed {
            self.check_conflict_version(path,expected_local.context("WPS conflict original unavailable")?,&node)?;
        }
        // The local file may have changed while the download was in flight.
        self.ensure_local_unchanged(path, expected_local)?;
        if !seed_only{
            // Resolve ambiguity before any conflict retention or destination
            // publication. Ordinary private readback alone is not a receipt.
            self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;
        }
        let dest = self.w.path(path)?;
        if dest.is_dir() {
            bail!("cannot replace local directory with downloaded file: {path}");
        }
        if seed_only{
            let base=self.baseline.get(path).context("saved-seed prior upload baseline unavailable")?;
            ensure!(base.hash==download.hash&&base.size==download.size,"saved-seed downloaded bytes differ from verified upload");
            let current=self.seed_only_snapshot()?;
            let now=current.get(path).context("saved-seed remote item changed")?;
            ensure!(now.id==node.id&&now.fver==node.fver&&now.group_id==node.group_id&&now.parent_id==node.parent_id&&
                now.size==node.size&&now.fsha==node.fsha,"saved-seed remote download identity changed");
        }else if own==OwnVersion::NotAtStake{
            let old=if expected_local.is_some(){OldFile::Checked(&own)}else{OldFile::NotOnDisk};
            if let Some(base)=self.baseline.get(path){self.preserve_upload_revision(path,base,remote,Some(&download.hash),old)?;}
        }
        self.ensure_local_unchanged(path, expected_local)?;
        let expected_hash = download.hash.clone();
        let downloaded_size = download.size;
        let mut created_stage_id=None;
        let mut held_download:Option<SeedOnlyHeldDownload>=if seed_only{
            bail!("saved-seed native owned final stage required")
        }else if reviewed && self.provider.is_some(){
            #[cfg(windows)]
            {
                let expected=expected_local.context("WPS conflict source missing")?;
                self.check_conflict_version(path,expected,&node)?;
                created_stage_id=Some(self.publish_reviewed_cloud_file(
                    path,expected,download.file,&expected_hash,downloaded_size)?);
            }
            #[cfg(not(windows))]
            bail!("WPS cloud conflict requires Windows");
            None
        }else if expected_local.is_none(){
            // Another local writer may create this path after our last inspection.
            // Do not remove or overwrite a newly appeared item, including a placeholder.
            created_stage_id=persist_absent_ordinary_download(download.file,&dest,path)?;
            None
        }else{
            // The provider owns placeholder replacement. Never unlink a
            // placeholder by pathname to recover from a failed/unsupported
            // provider update. Ordinary replacement retains its former atomic
            // publication semantics; this readback is not filesystem CAS.
            #[cfg(windows)]
            {bail!("Windows ordinary replacement requires held no-replace transaction")}
            #[cfg(not(windows))]
            {
                let expected=expected_local.context("WPS ordinary download destination expectation unavailable")?;
                require_ordinary_download_destination(&dest,expected)?;
                ensure!(!matches!(&own,OwnVersion::OnlyLocal{..}),"WPS retained local version HOLD: identity-bound native rename unavailable");
                if expected.hash!=expected_hash{replaced_row=self.begin_replaced_version(path,expected,&own,"",&node,None)?;}
                stop_here(10)?;
                if let Some(row)=replaced_row{self.arm_replaced_version_publication(row)?;}
                download.file.persist(&dest).map_err(|e| anyhow!("replace local file {path}: {}", e.error))?;
                stop_here(12)?;
                None
            }
        };
        let local = if let Some(held)=held_download.as_mut(){held.entry(&dest,&expected_hash,downloaded_size)?}
            else{self.w.inspect(path, None, true)?};
        ensure!(local.kind == "file" && local.hash == expected_hash && local.size == downloaded_size, "downloaded file failed local verification: {path}");
        if reviewed && self.provider.is_some(){
            ensure!(created_stage_id.as_ref()==Some(&local.file_key),"WPS conflict publication changed");
        }
        let mut base = Baseline::from_parts(&local, &node.as_file(), node.parent_id);
        base.stored_codec = Some(decoded_codec.to_owned());
        if let Some(old)=self.baseline.get(path){if old.remote_id==node.id&&old.group_id==node.group_id&&old.upload_revision.as_ref().is_some_and(|r|r.hash==local.hash&&r.size==local.size){base.upload_revision=old.upload_revision.clone();}}
        if seed_only{
            ensure!(base.upload_revision.is_some(),"saved-seed download cannot adopt an unconfirmed upload revision");
        }else if base.upload_revision.is_none(){base.upload_revision=self.adopt_observed_upload_revision(path,&local,&node)?;}
        if let Some(held)=held_download.as_mut(){
            self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::DownloadBaseline;
            let current=held.entry(&dest,&expected_hash,downloaded_size)?;
            ensure!(current.file_key==local.file_key&&current.modified==local.modified,"saved-seed held download baseline identity changed");
        }
        // This is a presentation receipt only. A same-byte newcomer may have
        // passed the ordinary path readback; never grant it the old transfer.
        let verified_created=verified_creation_baseline(created_stage_id,&base.local_file_key);
        replace_baseline_tree_atomic(&mut self.db,&mut self.baseline,path,base)?;
        if let Some(row)=replaced_row{self.finish_replaced_version(row,RetainedCompletion::Local(None))?;}
        let _ = cloudsync_base::storage_transforms::DiscoveredCodecs::remove(&self.w.state, path);
        self.discovered_codecs.remove(&path.replace('\\', "/").to_lowercase());
        #[cfg(windows)]
        if !seed_only && self.provider.is_some() && Self::placeholder_eligible(path) {
            if decoded_codec == "plain" && self.placeholder_identity(path, &node).is_some_and(|id| id.size == local.size) {
                let mut pending_mark = false;
                let _ = self.mark_observed_file(path, &local, &node, &mut pending_mark);
            } else {
                let _ = cloud::mark_resident_synced(&dest, &local);
            }
        }
        if seed_only{
            self.seed_only_download_held=Some(held_download.take().context("saved-seed held download unavailable after baseline")?);
            self.seed_only_download_witness=Some((downloaded_size,expected_hash));
        }
        Self::activity(path, "downloaded", cloudsync_base::sync_protocol::ItemKind::File, downloaded_size);
        *created_feedback_id=verified_created;
        Ok(())
    }

    fn apply_create_placeholder(&mut self, path: &str, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let node = self.resolve_remote_node(remote, path, "file")?;
        if self.seed_only_scope.is_none(){self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;}
        self.ensure_local_unchanged(path, None)?;
        let Some(identity) = self.placeholder_identity(path, &node) else { return self.apply_download(path, remote, None) };
        let Some(provider) = self.provider.as_ref() else { return self.apply_download(path, remote, None) };
        // Bounded incremental cross-device header probe (<= 8 new files/pass,
        // zero cost on large/initial 10M-file syncs).
        let mut probed_missing_key = false;
        if self.seed_only_scope.is_none()
            && self.header_probes_left > 0
            && node.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64
        {
            self.header_probes_left -= 1;
            if let Ok(kind) = self.client.probe_object_header(node.group_id, node.id, node.size) {
                match kind {
                    wps365_sdk::transform::SelfDescribingKind::CsComp(_) => {
                        return self.apply_download(path, remote, None);
                    }
                    wps365_sdk::transform::SelfDescribingKind::RcloneCrypt => {
                        let has_key = self.client.transform_policy().is_some_and(|p| p.has_crypt_key());
                        if has_key {
                            return self.apply_download(path, remote, None);
                        }
                        probed_missing_key = true;
                    }
                    wps365_sdk::transform::SelfDescribingKind::Plain => {}
                }
            }
        }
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
                if probed_missing_key {
                    base.stored_codec = Some("crypt".to_owned());
                }
                replace_baseline_tree_atomic(&mut self.db,&mut self.baseline,path,base)?;
                Self::activity(path, cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED, cloudsync_base::sync_protocol::ItemKind::File, node.size);
                if probed_missing_key {
                    cloudsync_base::storage_transforms::report_decrypt_error(
                        Some(&dest),
                        path,
                        cloudsync_base::storage_transforms::DecryptFailureKind::MissingKey,
                        false,
                    );
                }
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
        if self.seed_only_scope.is_none(){self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;}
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
        // A placeholder in sync with its data holds the bytes of the upload.
        // Without the data there is nothing local to lose.
        let on_disk=cloud::placeholder_on_disk_bytes(&dest)?.with_context(||format!("WPS placeholder size on disk unavailable: {path}"))?;
        let hydrated=on_disk>=le.size;
        let held=base.upload_revision.as_ref().filter(|_|hydrated)
            .map(|own|Entry{hash:own.hash.clone(),size:own.size,..le.clone()});
        let own=match &held{Some(held)=>self.own_version_at_stake(path,held,&node)?,None=>OwnVersion::NotAtStake};
        if own==OwnVersion::NotAtStake{
            self.preserve_upload_revision(path,&base,remote,None,if hydrated{OldFile::Checked(&own)}else{OldFile::NotOnDisk})?;
        }
        let row=match (&held,&own){
            (Some(held),OwnVersion::OnlyLocal{copy,..})=>self.begin_replaced_version(path,held,&own,copy,&node,None)?,
            (Some(held),_)=>self.begin_replaced_version(path,held,&own,"",&node,None)?,
            _=>None,
        };
        let mut retained_move=None;
        let updated=if matches!(&own,OwnVersion::OnlyLocal{..}){
            let id=row.context("retained local version intent missing")?;
            #[cfg(windows)] self.revert_retained_placeholder(id,provider,&current)?;
            #[cfg(not(windows))] bail!("WPS retained placeholder requires Windows");
            retained_move=Some(self.keep_as_copy(id)?);
            self.arm_replaced_version_publication(id)?;
            provider.create(&dest,&next)
        }else{
            if let Some(id)=row{self.arm_replaced_version_publication(id)?;}
            provider.update(&dest,&current,&next)
        };
        match updated {
            Ok(()) => {
                let synthetic = next.entry();
                let mut updated = Baseline::from_parts(&synthetic, &node.as_file(), node.parent_id);
                updated.local_file_key = if matches!(own,OwnVersion::OnlyLocal{..}) {
                    model::file_key(&dest, &fs::symlink_metadata(&dest)?)
                } else { le.file_key.clone() };
                if !base.fsha.is_empty()&&!node.fsha.is_empty()&&base.remote_size==node.size&&base.fsha.eq_ignore_ascii_case(&node.fsha){updated.upload_revision=base.upload_revision.clone();}
                replace_baseline_tree_atomic(&mut self.db,&mut self.baseline,path,updated)?;
                if let Some(row)=row{self.finish_replaced_version(row,RetainedCompletion::Local(retained_move.as_ref()))?;}
                Self::activity(path, cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED, cloudsync_base::sync_protocol::ItemKind::File, node.size);
                Ok(())
            }
            Err(error) => Err(error.context("WPS placeholder update unconfirmed; existing object retained for next qualified observation")),
        }
    }

    // A filtered scan can miss an existing or newly restored leaf. Recheck
    // its unfiltered parent before acquiring local deletion handles. When a
    // parent folder itself was deleted remotely, walk up to the shallowest
    // absent ancestor whose parent still exists remotely (or is a selected root).
    fn verify_remote_absence_for_local_delete(
        &self,
        path: &str,
        base: &Baseline,
        remote: &BTreeMap<String, RemoteNode>,
    ) -> Result<()> {
        ensure!(base.kind == "file" || base.kind == "dir", "WPS local deletion requires a file or directory baseline");
        let mut target_base = base;
        if !remote.is_empty() {
            let mut cur = path;
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if remote.contains_key(parent) || self.roots.iter().any(|r| r.display == parent) {
                    break;
                }
                if let Some(parent_base) = self.baseline.get(parent) {
                    target_base = parent_base;
                    cur = parent;
                } else {
                    break;
                }
            }
        }
        let found = self
            .client
            .observe_delete_target(
                target_base.group_id,
                target_base.parent_id,
                target_base.remote_id,
                &target_base.remote_name,
            )
            .context("WPS remote absence unverified; local item retained")?;
        ensure!(found.is_none(), "WPS remote object or name still present; local item retained");
        self.client.check_bound_sync_session()?;
        Ok(())
    }

    /// The remote file was deleted while our local copy is still the clean
    /// placeholder for that version. Remove it through Cloud Filter so no
    /// hydration or ordinary file deletion is involved.
    fn apply_delete_placeholder(&mut self, path: &str, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>) -> Result<()> {
        let _route=local_delete_dispatch(self.options.delete_local,self.explicit_local_recycle_requested,true)?;
        let Some(base) = self.baseline.get(path).cloned() else { return Ok(()) };
        if self.seed_only_scope.is_none(){self.require_upload_action_clear(path,base.group_id,base.parent_id,&base.remote_name,base.remote_id,None)?;}
        self.verify_remote_absence_for_local_delete(path, &base, remote)?;
        let le = local.get(path).with_context(|| format!("missing local entry for placeholder delete {path}"))?;
        self.ensure_local_unchanged(path, Some(le))?;
        let dest = self.w.path(path)?;
        let present=match fs::symlink_metadata(&dest){
            Ok(_)=>true,
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>false,
            Err(error)=>return Err(error.into()),
        };
        if present {
            if let Some(provider) = self.provider.as_ref() {
                let Some(current) = wps_placeholder_at(&dest, path)? else {
                    return Err(anyhow!("WPS placeholder changed before removal: {path}"));
                };
                ensure!(current.hash() == le.hash && current.size == le.size, "WPS placeholder changed before removal: {path}");
                provider.remove(&dest, &current)?;
            } else {
                bail!("WPS placeholder removal requires its registered provider; file retained");
            }
        }
        self.remove_baseline_tree(path)?;
        remove_baseline_subtree(&mut self.baseline, path);
        Self::activity(path, "removed", cloudsync_base::sync_protocol::ItemKind::File, base.size);
        Ok(())
    }

    // Both ordinary restores and conflicts must verify the stored bytes before
    // moving a local edit or adopting the remote revision as already identical.
    fn verify_listed_download(path: &str, node: &RemoteNode, download: &wps365_sdk::B3Download) -> Result<()> {
        Self::verify_listed_payload(path,node,download.stored_size,&download.stored_sha1)
    }
    fn verify_listed_payload(path:&str,node:&RemoteNode,stored_size:u64,stored_sha1:&str)->Result<()>{
        // WPS listing size/sha1 describe the real bytes for regular files.
        // Converted `.pof` exports may legitimately differ, so they keep only
        // the streamed download's own BLAKE3/size verification below.
        if Self::placeholder_eligible(path) {
            // Remote listing size/sha1 describe the stored object; download.size
            // and download.hash describe the decoded logical plaintext.
            ensure!(stored_size == node.size, "downloaded file size mismatch for {path}: expected {}, got {}", node.size, stored_size);
            if !node.fsha.is_empty() {
                ensure!(stored_sha1.eq_ignore_ascii_case(&node.fsha), "downloaded file sha1 mismatch for {path}");
            }
        }
        Ok(())
    }

    // Equal local and remote bytes can be observed after explicit pending
    // clearance or an interrupted baseline save. A dirty placeholder must
    // also receive the verified identity or Explorer will keep it pending.
    // Only an exactly bound, clean placeholder can drop queued flags.
    #[cfg(windows)]
    fn settle_explorer_file(&self, target:&Path, expected:&WpsIdentity, key:&str) -> bool {
        if key.is_empty() || self.provider.is_none()
            || !fs::symlink_metadata(target).is_ok_and(|m|m.is_file() && model::file_key(target,&m)==key)
            || !cloud::wps_placeholder_at(target,&expected.path).is_ok_and(|id|id.as_ref()==Some(expected)) {
            return false;
        }
        cloud::refresh_verified_item(target)
    }

    // A lost Cloud Files tag leaves a content digest on disk and a provider
    // identity in the index. Verify before creating a transfer or staging copy.
    // The prior file key may be absent after a legacy detach.
    #[cfg(windows)]
    fn rebind_detached_copies(&mut self, local:&Entries, remote:&BTreeMap<String,RemoteNode>, rules:&Rules) -> Result<()> {
        if self.client.transform_active() || !self.client.ordinary_commit_metadata_supported() { return Ok(()); }
        let pending=upload_confirmation::UploadTargets::load(&self.db)?;
        for (path,entry) in local {
            let (Some(old),Some(node))=(self.baseline.get(path),remote.get(path)) else {continue};
            if old.kind!="file" || entry.kind!="file" || old.local_matches(entry) || entry.file_key.is_empty()
                || old.size!=entry.size || entry.size!=node.size || node.fsha.len()!=40
                || !matches_base_remote(old,node) || old.remote_name!=node.remote_name
                || old.parent_id!=node.parent_id || !self.is_synced_path(rules,path)
                || !Self::placeholder_eligible(path)
                || old.hash!=WpsIdentity::synthetic_hash(node.group_id,node.id,node.fver,node.size,&node.fsha)
                || self.client.resolve_transform_for_path(path)?.active() { continue; }
            let mut cursor=Some(path.as_str());
            let mut protected=false;
            while let Some(name)=cursor {
                if pending.intersects(name,self.baseline.get(name),remote.get(name)) { protected=true; break; }
                cursor=name.rsplit_once('/').map(|(parent,_)|parent);
            }
            if protected {continue;}
            let target=self.w.path(path)?;
            if cloud::is_placeholder(&target) {
                let Some(id)=cloud::wps_identity_at(&target)? else {continue};
                if id.path!=*path || id.group_id!=node.group_id || id.file_id!=node.id
                    || id.fver!=node.fver || cloud::wps_placeholder_at(&target,path)?.is_some(){continue;}
            }
            use protocol_digest::Digest;
            let mut sha=protocol_digest::Sha1::new();
            let file=fs::File::open(&target)?;
            let source=cloudsync_transfer_io::file::Reader::new(&file,0)?;
            let mut source=std::io::BufReader::with_capacity(128*1024,source);
            if std::io::copy(&mut source,&mut sha)?!=entry.size {continue;}
            let checksum=::hex::encode(sha.finalize());
            if !checksum.eq_ignore_ascii_case(&node.fsha)
                || !self.already_current_upload(path,entry,node,&entry.hash,&checksum,entry.size)? {continue;}
            let mut base=old.clone();
            base.hash=entry.hash.clone();
            base.local_file_key=entry.file_key.clone();
            base.local_mtime=entry.modified;
            self.save_baseline(path,&base)?;
            self.baseline.insert(path.clone(),base);
            if let Some(retry)=&mut self.startup_refresh { retry.insert(path.clone()); }
        }
        Ok(())
    }

    // Do this before an unrelated upload can fail or wait for a receipt.
    // Only exact, unchanged, physically bound items qualify. An empty volatile
    // flag store is not evidence that Explorer refreshed the item.
    #[cfg(windows)]
    fn refresh_startup_items(&mut self,local:&mut Entries,remote:&BTreeMap<String,RemoteNode>,
        actions:&[Action],report:&mut PassReport,rules:&Rules)->Result<()>{
        if self.provider.is_none() || self.startup_refresh.as_ref().is_some_and(BTreeSet::is_empty){return Ok(());}
        let pending=upload_confirmation::UploadTargets::load(&self.db)?;
        let changing:BTreeSet<_>=actions.iter().map(Action::path).collect();
        let mut retry=BTreeSet::new();
        let names=self.startup_refresh.take().unwrap_or_else(||self.baseline.keys().cloned().collect());
        for name in names {
            let (Some(base),Some(entry),Some(node))=(self.baseline.get(&name),local.get(&name),remote.get(&name)) else{continue};
            if base.kind!="file" || changing.contains(name.as_str()) || report.conflicts.contains_key(&name)
                || !self.is_synced_path(rules,&name) || !base.local_matches(entry) || !matches_base_remote(base,node)
                || base.local_file_key.is_empty() || entry.file_key!=base.local_file_key {continue;}
            let mut ancestor=Some(name.as_str());
            let mut held=false;
            while let Some(path)=ancestor {
                if changing.contains(path) || report.conflicts.contains_key(path)
                    || pending.intersects(path,self.baseline.get(path),remote.get(path)){held=true;break;}
                ancestor=path.rsplit_once('/').map(|(parent,_)|parent);
            }
            if held {retry.insert(name);continue;}
            let Ok(target)=self.w.path(&name) else {continue};
            let Some(next)=self.placeholder_identity(&name,node) else{
                if Self::placeholder_eligible(&name) {
                    if cloud::resident_placeholder_clean_hash(&target, entry.size).ok().flatten().as_deref() == Some(entry.hash.as_str()) {
                        cloud::refresh_verified_item(&target);
                    } else if let Err(error) = cloud::mark_resident_synced(&target, entry) {
                        eprintln!("WPS startup resident mark deferred for {name}: {error:#}");
                        retry.insert(name);
                    }
                }
                continue;
            };
            if next.size!=base.size {
                if Self::placeholder_eligible(&name) {
                    if let Err(error) = cloud::mark_resident_synced(&target, entry) {
                        eprintln!("WPS startup resident mark deferred for {name}: {error:#}");
                        retry.insert(name);
                    }
                }
                continue;
            }
            if next.hash()==base.hash {
                if !self.settle_explorer_file(&target,&next,&entry.file_key){retry.insert(name);}
                continue;
            }

            // An ordinary, pre-FOD baseline holds the content BLAKE3, not a
            // synthetic placeholder identity. A different failing upload can
            // abort the pass before the end-of-pass retrofit is reached.
            // Verify local bytes, file identity and the unchanged remote
            // revision here. No cloud write, deletion or range fetch.
            if cloud::is_placeholder(&target) {
                let Some(id)=cloud::wps_identity_at(&target)? else {continue};
                if id.path!=name || id.group_id!=node.group_id || id.file_id!=node.id ||
                    id.fver>node.fver || cloud::wps_placeholder_at(&target,&name)?.is_some() {continue;}
            }
            let mut pending_display=false;
            if let Some(updated)=self.mark_observed_file(&name,entry,node,&mut pending_display)? {
                local.insert(name.clone(),updated);
                // Repairing a local icon must not produce an upload in Recent activity.
            }else if pending_display {
                report.retry_paths.insert(name.clone());
                report.protect_ancestors(&name);
                let plan=ExplorerPlan::new(&self.w.root,std::iter::empty(),true);
                let witness=plan.failure_witness(&target,Some(&entry.file_key));
                super::explorer_progress::verified_unchanged_upload_feedback(
                    &target,witness.as_ref(),Some(cloudsync_base::platform::FileFeedback::RepresentationPending));
                retry.insert(name);
            }
        }
        self.startup_refresh=Some(retry);
        Ok(())
    }

    fn mark_observed_file(&mut self, path:&str, local:&Entry, node:&RemoteNode,
        representation_pending:&mut bool) -> Result<Option<Entry>> {
        let Some(provider)=&self.provider else {return Ok(None)};
        let target=self.w.path(path)?;
        let mut base=self.baseline.get(path).context("observed baseline unavailable")?.clone();
        ensure!(matches_base_remote(&base,node) && base.local_matches(local)
            && !local.file_key.is_empty() && base.local_file_key==local.file_key
            && model::file_key(&target,&fs::symlink_metadata(&target)?)==local.file_key,
            "WPS observed file changed before placeholder update");
        let Some(identity)=self.placeholder_identity(path,node).filter(|id| id.size == local.size) else {
            if Self::placeholder_eligible(path) {
                if let Err(error)=cloud::mark_resident_synced(&target,local) {
                    *representation_pending=true;
                    eprintln!("WPS observed content verified but resident placeholder update failed: {error:#}");
                }
            }
            return Ok(None);
        };
        if let Err(error)=provider.mark(&target,&identity,local) {
            *representation_pending=true;
            eprintln!("WPS observed content verified but placeholder update failed: {error:#}");
            return Ok(None);
        }
        #[cfg(windows)]
        self.settle_explorer_file(&target,&identity,&local.file_key);
        let mut entry=identity.entry();
        entry.file_key=local.file_key.clone();
        base.hash=entry.hash.clone();
        base.size=entry.size;
        base.local_mtime=entry.modified;
        self.save_baseline(path,&base)?;
        self.baseline.insert(path.to_owned(),base);
        Ok(Some(entry))
    }

    fn adopt_equal_file(&mut self,path:&str,local:&Entry,node:&RemoteNode,representation_pending:&mut bool)->Result<()> {
        self.adopt_equal_file_with_codec(path,local,node,None,representation_pending)
    }

    fn adopt_equal_file_with_codec(&mut self,path:&str,local:&Entry,node:&RemoteNode,stored_codec:Option<&str>,representation_pending:&mut bool)->Result<()> {
        let mut base=Baseline::from_parts(local,&node.as_file(),node.parent_id);
        base.stored_codec=stored_codec.map(str::to_owned).or_else(||self.baseline.get(path).and_then(|b|b.stored_codec.clone()));
        base.upload_revision=self.adopt_observed_upload_revision(path,local,node)?;
        self.save_baseline(path,&base)?;
        self.baseline.insert(path.to_owned(),base);
        self.mark_observed_file(path,local,node,representation_pending)?;
        Ok(())
    }

    fn apply_conflict(&mut self, path: &str, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>,representation_pending:&mut bool,reviewed:bool,created_feedback_id:&mut Option<String>) -> Result<()> {
        let le = local.get(path).with_context(|| format!("conflict planner lost local entry {path}"))?.clone();
        let Some(re) = remote.get(path).cloned() else {
            bail!("conflict planner lost remote entry {path}");
        };
        if self.seed_only_scope.is_none(){
            self.require_upload_action_clear(path,re.group_id,re.parent_id,&re.remote_name,re.id,
                (le.kind=="dir"||re.kind=="dir").then_some((remote,re.kind=="dir")))?;
        }
        self.ensure_local_unchanged(path, Some(&le))?;
        if le.kind == "file" && re.kind == "file" {
            let recorded_codec = self.baseline.get(path).and_then(|b| b.stored_codec.as_deref());
            let (download, decoded_codec) = self.client.download_b3_to_for_path_with_codec_report(re.group_id, re.id, path, recorded_codec, &self.w.work, None)?;
            Self::verify_listed_download(path, &re, &download)?;
            if reviewed {self.check_conflict_version(path,&le,&re)?;}
            // Preserve edits made while the remote version was downloading.
            self.ensure_local_unchanged(path, Some(&le))?;
            if self.seed_only_scope.is_none(){self.require_upload_action_clear(path,re.group_id,re.parent_id,&re.remote_name,re.id,None)?;}
            if download.size == le.size && download.hash == le.hash {
                return self.adopt_equal_file_with_codec(path,&le,&re,Some(decoded_codec),representation_pending);
            }
            if let Some(base)=self.baseline.get(path){if base.upload_revision.as_ref().is_some_and(|r|r.hash!=le.hash||r.size!=le.size){self.preserve_upload_revision(path,base,remote,Some(&download.hash),OldFile::MovedAside)?;}}
            self.ensure_local_unchanged(path,Some(&le))?;
            let prior=observe_conflict_baseline_tree(&self.db,&self.baseline,path)?;
            let conflict = self.unique_conflict_path(path, local, remote)?;
            let original = self.w.path(path)?;
            let target = self.w.path(&conflict)?;
            #[cfg(windows)]
            if self.provider.is_some() && cloud::is_resident_placeholder(&original) {
                let _ = cloud::revert_resident_exact(&original, &le)?;
            }
            move_wps_conflict_copy(&original, &target).with_context(|| format!("preserve local conflict copy {path}"))?;
            if reviewed {
                Self::activity(&conflict, "preserved", cloudsync_base::sync_protocol::ItemKind::File, le.size);
            } else {
                Self::activity(&conflict, "conflict", cloudsync_base::sync_protocol::ItemKind::File, le.size);
                super::explorer_progress::terminal_feedback(&target,cloudsync_base::platform::FileFeedback::Conflict);
            }
            let downloaded_size = download.size;
            let expected_hash = download.hash.clone();
            let published=persist_wps_canonical_conflict(download.file,&original,path)?;
            let local_remote = self.w.inspect(path, None, true)?;
            ensure!(local_remote.kind == "file" && local_remote.hash == expected_hash && local_remote.size == downloaded_size, "conflict file verification failed: {path}");
            if reviewed && self.provider.is_some() {
                ensure!(published.as_ref()==Some(&local_remote.file_key),"WPS conflict publication changed");
                *created_feedback_id=published;
            }
            let mut base = Baseline::from_parts(&local_remote, &re.as_file(), re.parent_id);
            base.stored_codec = Some(decoded_codec.to_owned());
            settle_resolved_conflict_baseline(&mut self.db,&mut self.baseline,path,&prior,base)?;
            if self.provider.is_some() && Self::placeholder_eligible(path) {
                if reviewed || decoded_codec != "plain" || self.path_effective_transformed(path) {
                    self.mark_observed_file(path,&local_remote,&re,representation_pending)?;
                }
            }
        } else {
            if le.kind=="dir"{
                self.verify_local_subtree(path,local)?;
                bail!("WPS directory conflict relocation requires a held physical tree; current folder retained");
            }
            let conflict = self.unique_conflict_path(path, local, remote)?;
            let original = self.w.path(path)?;
            let target = self.w.path(&conflict)?;
            move_wps_conflict_copy(&original, &target).with_context(|| format!("preserve local conflict copy {path}"))?;
            Self::activity(&conflict, "conflict", cloudsync_base::sync_protocol::ItemKind::File, le.size);
            super::explorer_progress::terminal_feedback(&target,cloudsync_base::platform::FileFeedback::Conflict);
            self.remove_baseline_tree(path)?;
            remove_baseline_subtree(&mut self.baseline, path);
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

    fn shared_upload_journal(&self)->Result<Option<transfer_intent::Journal>>{
        if self.seed_only_scope.is_some(){return Ok(None)}
        transfer_intent::Journal::open(&self.w,&self.db,false)
    }
    fn shared_upload_path_clear(&self,path:&str)->Result<()>{
        if let Some(journal)=self.shared_upload_journal()?{journal.require_path_clear(path)?;}
        Ok(())
    }
    fn require_upload_action_clear(&self,path:&str,group:i64,parent:i64,name:&str,id:i64,subtree:Option<(&BTreeMap<String,RemoteNode>,bool)>)->Result<()>{
        self.require_retained_path_clear(path)?;
        if let Some(journal)=self.shared_upload_journal()?{
            journal.require_clear(path,group,parent,name,id)?;
            if let Some((remote,true))=subtree{
                if !journal.active_operations()?.is_empty(){
                // Include all observed descendants for remote aliases, not
                // merely strings that happen to share a local prefix.
                let prefix=format!("{path}/");let children=remote.values().filter(|n|n.path.starts_with(&prefix));
                for child in children{
                    journal.require_clear(&child.path,child.group_id,child.parent_id,&child.remote_name,child.id)?;
                }
                }
            }
        }
        ensure_pending_upload_action_clear(&self.db,path,group,parent,name,id,subtree)
    }
    fn require_upload_file_rename_clear(&self,old_path:&str,old_group:i64,old_parent:i64,old_name:&str,old_id:i64,new_path:&str,new_group:i64,new_parent:i64,new_name:&str,new_id:i64,rename_then_move:bool)->Result<()>{
        self.require_retained_path_clear(old_path)?;self.require_retained_path_clear(new_path)?;
        if let Some(journal)=self.shared_upload_journal()?{
            journal.require_clear(old_path,old_group,old_parent,old_name,old_id)?;
            journal.require_clear(new_path,new_group,new_parent,new_name,new_id)?;
            if rename_then_move{journal.require_clear(old_path,old_group,old_parent,new_name,old_id)?;}
        }
        ensure_pending_file_rename_clear(&self.db,old_path,old_group,old_parent,old_name,old_id,new_path,new_group,new_parent,new_name,new_id,rename_then_move)
    }
    fn apply_action(&mut self, action: Action, local: &BTreeMap<String, Entry>, remote: &BTreeMap<String, RemoteNode>,progress:impl FnOnce()->Option<TransferProgress>,effects: &mut ActionEffects, reviewed:bool) -> Result<()> {
        self.client.check_bound_sync_session()?;
        let ActionEffects {
            representation_pending,
            created_feedback_id,
            retained_remote_directory,
            retained_local_directory,
        } = effects;
        let action_path = action.path().to_owned();
        self.require_native_replacement_path_clear(&action_path)?;
        self.shared_upload_path_clear(&action_path)?;
        let is_update = matches!(&action, Action::UpdateFile { .. });
        let remote_directory_delete=matches!(&action,Action::DeleteRemoteDir{..});
        let local_directory_delete=matches!(&action,Action::DeleteLocalDir{..});
        match action {
            Action::Conflict { path } => self.apply_conflict(&path, local, remote,representation_pending,reviewed,created_feedback_id),
            Action::CreateRemoteDir { path } => {
                let le = local.get(&path).with_context(|| format!("missing local directory {path}"))?;
                ensure!(le.kind == "dir", "local entry is not a directory: {path}");
                let (_, segment) = split_parent(&path);
                let (group_id, parent_id) = self.remote_parent_for(&path, local, remote)?;
                if self.seed_only_scope.is_none(){
                    if pending_planner_bookkeeping(&self.db,&path,self.baseline.get(&path),remote.get(&path),remote,false)?{
                        return Err(super::startup::reconciliation_required("Unconfirmed WPS upload intersects directory creation target"));
                    }
                    self.require_upload_action_clear(&path,group_id,parent_id,segment,0,None)?;
                }
                // Reuse an existing same-name directory when WPS reports it.
                if let Some(existing) = remote.get(&path).filter(|n| n.kind == "dir" && n.group_id == group_id && n.parent_id == parent_id && !n.is_root && n.path == path && n.remote_name == segment) {
                    let mut base = Baseline::dir(existing.group_id, existing.id, existing.parent_id, &existing.remote_name, existing.mtime, existing.fver);
                    base.local_mtime = le.modified;
                    base.local_file_key = le.file_key.clone();
                    self.save_baseline(&path, &base)?;
                    self.baseline.insert(path, base);
                    return Ok(());
                }
                self.reserve_wire_name(group_id, parent_id, segment, None)?;
                let created = self.client.create_folder(group_id, parent_id, segment)?;
                let mut created = created;
                ensure!(created.id > 0, "WPS create_folder returned invalid folder id for {path}");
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
                Self::activity(&action_path, "uploaded", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                Ok(())
            }
            Action::CreateLocalDir { path } => {
                let re = self.resolve_remote_node(remote, &path, "dir")?;
                if self.seed_only_scope.is_none(){
                    if pending_planner_bookkeeping(&self.db,&path,self.baseline.get(&path),Some(&re),remote,false)?{
                        return Err(super::startup::reconciliation_required("Unconfirmed WPS upload intersects directory creation target"));
                    }
                }
                let dir_path = self.w.path(&path)?;
                fs::create_dir_all(&dir_path)?;
                let mut base = Baseline::dir(re.group_id, re.id, re.parent_id, &re.remote_name, re.mtime, re.fver);
                if let Ok(meta) = fs::symlink_metadata(&dir_path) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        base.local_mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default();
                        base.local_file_key = model::file_key(&dir_path, &meta);
                    }
                }
                self.save_baseline(&path, &base)?;
                self.baseline.insert(path.clone(), base);
                Self::activity(&path, "downloaded", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                Ok(())
            }
            Action::DeleteRemoteDir { path } | Action::DeleteRemoteFile { path } => {
                let Some(base) = self.baseline.get(&path).cloned() else { return Ok(()) };
                if base.remote_id == 0 || base.group_id == 0 {
                    bail!("refusing to delete protected WPS root {path}");
                }
                if remote_directory_delete || base.kind == "dir" {
                    ensure!(self.options.delete_remote, "WPS remote deletion is disabled; item retained");
                    ensure!(remote_directory_delete && base.kind == "dir" && remote.get(&path).is_some_and(|node|
                        !node.is_root && node.kind == "dir" && node.group_id == base.group_id &&
                        node.id == base.remote_id && node.parent_id == base.parent_id &&
                        node.remote_name == base.remote_name), "WPS planned directory delete identity changed; folder retained");
                    let has_descendants = self.baseline.keys().any(|k| is_descendant(k, &path))
                        || remote.keys().any(|k| is_descendant(k, &path));
                    let remote_empty = !has_descendants
                        && self.seed_only_scope.is_none()
                        && self.client.observe_folder_empty(base.group_id, base.remote_id)?;
                    // Non-empty directory deletion remains unqualified: only a
                    // provably empty folder (0 unfiltered remote children and 0
                    // baseline descendants) may be deleted without recursion.
                    if !remote_empty {
                        // A protected non-empty folder is a per-path outcome.
                        // Keep its whole baseline and issue no delete request.
                        // A failed observation above is still a real error.
                        self.ensure_local_unchanged(&path, None)?;
                        *retained_remote_directory = true;
                        return Ok(());
                    }
                    self.require_upload_action_clear(&path,
                        base.group_id,
                        base.parent_id,
                        &base.remote_name,
                        base.remote_id,
                        Some((remote, true)),
                    )?;
                    let Some(current) = self.client.observe_delete_target(base.group_id, base.parent_id, base.remote_id, &base.remote_name)? else {
                        self.ensure_local_unchanged(&path, None)?;
                        self.remove_baseline_tree(&path)?;
                        self.baseline.remove(&path);
                        Self::activity(&path, "removed", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                        return Ok(());
                    };
                    ensure!(
                        current.is_folder()
                            && current.id == base.remote_id
                            && current.groupid == base.group_id
                            && current.parentid == base.parent_id
                            && current.fname == base.remote_name,
                        "WPS planned delete snapshot target or version differs"
                    );
                    self.ensure_local_unchanged(&path, None)?;
                    self.client
                        .delete_node_once_acknowledged(base.group_id, base.remote_id)
                        .with_context(|| format!("delete empty WPS folder {path}"))?;
                    self.confirm_remote_deleted(&base, &path)?;
                    self.remove_baseline_tree(&path)?;
                    self.baseline.remove(&path);
                    Self::activity(&path, "removed", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                    return Ok(());
                }
                let observed=remote.get(&path).context("WPS planned delete snapshot identity unavailable")?;
                verify_remote_delete(self.options.delete_remote, &base, observed)?;
                if self.seed_only_scope.is_none(){
                    self.require_upload_action_clear(&path,observed.group_id,observed.parent_id,&observed.remote_name,observed.id,
                        (base.kind=="dir").then_some((remote,true)))?;
                }
                // Revalidate the unfiltered parent and the local absence as late
                // as possible. The provider still has no conditional delete.
                let Some(current) = self.client.observe_delete_target(base.group_id,base.parent_id,base.remote_id,&base.remote_name)? else {
                    ensure!(!self.track_original_recovery && !remote_original_receipt::has_receipts(&self.db)?,
                        "WPS delete target disappeared before submission");
                    self.ensure_local_unchanged(&path,None)?;
                    self.remove_baseline_tree(&path)?;
                    self.baseline.remove(&path);
                    Self::activity(&path, "removed", cloudsync_base::sync_protocol::ItemKind::File, base.size);
                    return Ok(());
                };
                verify_remote_delete(self.options.delete_remote,&base,
                    &RemoteNode::from_file(path.clone(),&current,current.parentid,false))?;
                self.ensure_local_unchanged(&path,None)?;
                #[cfg(windows)]
                if self.track_original_recovery||remote_original_receipt::has_receipts(&self.db)?{
                    self.original_tracking_lease.as_ref().context("WPS original tracking exact index owner unavailable")?.verify(self)?;
                }
                #[cfg(feature="owned-wps-loopback-fixture")]
                let fail_arm=self.take_namespace_fixture_fault(NamespaceFixtureFault::RemoteDeleteArm);
                #[cfg(feature="owned-wps-loopback-fixture")]
                let intent=remote_delete::Intent::arm_with_tracking(&mut self.db,&path,&base,self.track_original_recovery,fail_arm)?;
                #[cfg(not(feature="owned-wps-loopback-fixture"))]
                let intent=remote_delete::Intent::arm_with_tracking(&mut self.db,&path,&base,self.track_original_recovery)?;
                // The tracked arm may have required extra local database work.
                // Re-observe exact prior remote and local absence immediately
                // before the one mutation; drift leaves the already durable
                // intent for ordinary read-only reconciliation, never replay.
                #[cfg(windows)]
                if remote_original_receipt::is_armed(&self.db,&path)?{
                    self.original_tracking_lease.as_ref().context("WPS original tracking exact index owner unavailable")?.verify(self)?;
                    let now=self.client.observe_delete_target(base.group_id,base.parent_id,base.remote_id,&base.remote_name)?
                        .context("WPS tracked original absent after arm; preserve pending observation")?;
                    verify_remote_delete(self.options.delete_remote,&base,&RemoteNode::from_file(path.clone(),&now,now.parentid,false))?;
                    self.ensure_local_unchanged(&path,None)?;
                }
                self.client.delete_node_once_acknowledged(base.group_id,base.remote_id)
                    .with_context(||format!("delete WPS item {path}"))?;
                self.confirm_remote_deleted(&base,&path)?;
                intent.settle(self)?;
                Self::activity(&path, "removed", cloudsync_base::sync_protocol::ItemKind::File, base.size);
                Ok(())
            }
            Action::DeleteLocalFile { path } | Action::DeleteLocalDir { path } => {
                let route=local_delete_dispatch(self.options.delete_local,self.explicit_local_recycle_requested,false)?;
                let base = self.baseline.get(&path).cloned().with_context(|| format!("missing baseline for local delete {path}"))?;
                if self.seed_only_scope.is_none(){
                    self.require_upload_action_clear(&path,base.group_id,base.parent_id,&base.remote_name,base.remote_id,
                        (base.kind=="dir").then_some((remote,true)))?;
                }
                if !local_directory_delete {
                    self.verify_remote_absence_for_local_delete(&path, &base, remote)?;
                }
                let le = local.get(&path).cloned().with_context(|| format!("missing local entry for local delete {path}"))?;
                self.ensure_local_unchanged(&path, Some(&le))?;
                let dest = self.w.path(&path)?;
                let metadata = fs::symlink_metadata(&dest)?;
                if metadata.is_dir() {
                    ensure!(le.kind == "dir", "local path changed type since scan: {path}");
                    ensure!(!metadata.file_type().is_symlink(), "refusing to remove symlinked directory {path}");
                    let locally_empty = fs::read_dir(&dest)?.next().is_none();
                    let has_baseline_descendants = self.baseline.keys().any(|k| is_descendant(k, &path));
                    if locally_empty && !has_baseline_descendants && base.kind == "dir" {
                        // Verify remote folder (or its shallowest absent ancestor)
                        // is genuinely absent before removing the empty local folder.
                        self.verify_remote_absence_for_local_delete(&path, &base, remote)?;
                        #[cfg(windows)]
                        {
                            use std::os::windows::fs::MetadataExt;
                            ensure!(
                                metadata.file_attributes() & 0x400 == 0 || cloud::is_placeholder(&dest),
                                "WPS empty local folder deletion refused on foreign reparse point: {path}"
                            );
                        }
                        ensure!(
                            !le.file_key.is_empty() && model::file_key(&dest, &metadata) == le.file_key,
                            "WPS empty local folder identity changed; folder retained"
                        );
                        fs::remove_dir(&dest).with_context(|| format!("remove empty local WPS folder {path}"))?;
                    } else {
                        // Non-empty / protected / has baseline descendants:
                        // retain per-path so the rest of the workspace continues
                        // syncing and surface a one-click resolution dialog.
                        *retained_local_directory = true;
                        return Ok(());
                    }
                } else {
                    ensure!(!local_directory_delete&&le.kind == "file", "local path changed type since scan: {path}");
                    ensure!(!metadata.file_type().is_symlink(), "refusing to remove symlinked file {path}");
                    if route==LocalDeleteDispatch::RecycleOnly{
                        #[cfg(all(windows,debug_assertions,feature="owned-wps-recycle-fixture"))]
                        {
                            let mut capability=self.local_recycle_capability.take().context("WPS local recycle owner authority unavailable")?;
                            let raw=serde_json::to_string(&base)?;
                            let status=crate::wps_local_recycle_host_adapter::execute_qualified(&mut self.db,&mut capability,&path,&dest,
                                base.group_id,base.parent_id,base.remote_id,base.fver,&base.remote_name,&raw,
                                &base.local_file_key,&le.hash,le.size)?;
                            bail!("WPS local recycle disposition {:?}; prior baseline and intent retained; no replay",status);
                        }
                        #[cfg(not(all(windows,debug_assertions,feature="owned-wps-recycle-fixture")))]
                        bail!("WPS local recycle capability unavailable; file retained");
                    }
                    self.remove_verified_ordinary_local(&path,&base,&le)?;
                }
                self.remove_baseline_tree(&path)?;
                remove_baseline_subtree(&mut self.baseline, &path);
                let removed_kind = if local_directory_delete || base.kind == "dir" { cloudsync_base::sync_protocol::ItemKind::Dir } else { cloudsync_base::sync_protocol::ItemKind::File };
                let removed_size = if removed_kind == cloudsync_base::sync_protocol::ItemKind::Dir { 0 } else { base.size };
                Self::activity(&path, "removed", removed_kind, removed_size);
                Ok(())
            }
            Action::UploadNew { path } | Action::UpdateFile { path } =>
                self.apply_upload(path,is_update,local,remote,progress,representation_pending,reviewed),
            Action::DownloadFile { path } => {
                let expected = local.get(&path);
                self.apply_download_with_progress(&path, remote, expected,progress().as_ref(),created_feedback_id,reviewed,None)?;
                // The download already marked the file, and its baseline then names
                // the cloud object instead of the bytes. Try again only if that failed.
                if reviewed && self.provider.is_some() && !cloud::is_placeholder(&self.w.path(&path)?) {
                    let published=self.baseline[&path].local_entry();
                    self.mark_observed_file(&path,&published,&remote[&path],representation_pending)?;
                }
                Ok(())
            }
            Action::CreatePlaceholder { path } => self.apply_create_placeholder(&path, remote),
            Action::UpdatePlaceholder { path } => self.apply_update_placeholder(&path, local, remote),
            Action::DeleteLocalPlaceholder { path } => self.apply_delete_placeholder(&path, local, remote),
        }
    }

    /// Deleting is acknowledged asynchronously by WPS. Do not drop the baseline
    /// until a bounded fresh listing shows that the object is really gone.
    fn confirm_remote_deleted(&self, base: &Baseline, path: &str) -> Result<()> {
        let (group_id,parent_id,file_id)=(base.group_id,base.parent_id,base.remote_id);
        for attempt in 0..8 {
            if self.client.observe_delete_target(group_id,parent_id,file_id,&base.remote_name)?.is_none() {
                return Ok(());
            }
            if attempt < 7 {
                cloudsync_transfer_io::sleep(Duration::from_millis(150 * (attempt as u64 + 1).min(4)));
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
    fn retrofit_in_sync_placeholders(&mut self, rules: &Rules, remote: &BTreeMap<String, RemoteNode>,
        pending: Option<&upload_confirmation::UploadTargets>) -> Result<()> {
        if self.provider.is_none() {
            return Ok(());
        }
        let candidates: Vec<(String, Baseline)> = self
            .baseline
            .iter()
            .filter(|(path, base)| {
                base.kind == "file"
                    && self.is_synced_path(rules, path)
                    && Self::placeholder_eligible(path)
            })
            .map(|(path, base)| (path.clone(), base.clone()))
            .collect();
        let mut updated = 0usize;
        for (path, base) in candidates {
            let Some(re) = remote.get(&path) else { continue };
            if re.kind != "file" || !matches_base_remote(&base, re) {
                continue;
            }
            if let Some(pending) = pending {
                // Only settle an unrelated sibling. A pending file or a
                // protected ancestor/alias must not acquire an in-sync mark.
                let mut ancestor = Some(path.as_str());
                let mut protected = false;
                while let Some(name) = ancestor {
                    if pending.intersects(name, self.baseline.get(name), remote.get(name)) {
                        protected = true;
                        break;
                    }
                    ancestor = name.rsplit_once('/').map(|(parent, _)| parent);
                }
                if protected || base.local_file_key.is_empty() {
                    continue;
                }
            }
            let target = match self.w.path(&path) {
                Ok(target) => target,
                Err(error) => {
                    eprintln!("WPS in-sync retrofit skipped invalid path {path}: {error:#}");
                    continue;
                }
            };
            let Ok(meta) = fs::symlink_metadata(&target) else { continue };
            if !meta.is_file() || meta.file_type().is_symlink() { continue; }
            let next_opt = self.placeholder_identity(&path, re)
                .filter(|next| next.size == base.size && next.size == re.size);
            if let Some(next) = next_opt {
                let is_cloud = cloud::is_placeholder(&target);
                let is_resident = is_cloud && cloud::is_resident_placeholder(&target);
                if is_cloud && !is_resident {
                    continue;
                }
                let local = match self.w.inspect(&path, Some(&base.local_entry()), false) {
                    Ok(local) => local,
                    Err(error) => {
                        eprintln!("WPS in-sync retrofit skipped local inspection for {path}: {error:#}");
                        continue;
                    }
                };
                if local.kind != "file" || !base.local_matches(&local)
                    || (pending.is_some() && base.local_file_key != local.file_key) {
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
                        #[cfg(windows)]
                        self.settle_explorer_file(&target,&next,&refreshed.local_file_key);
                        self.baseline.insert(path.clone(), refreshed);
                        updated += 1;
                        println!("IN-SYNC RETROFIT {path}");
                    }
                    Err(error) => {
                        eprintln!("WPS in-sync retrofit failed for {path}: {error:#}");
                        if cloud::is_placeholder(&target) && !is_resident {
                            if let Err(revert) = self.provider.as_ref().expect("provider checked above").revert_local(&target) {
                                eprintln!("WPS in-sync retrofit rollback failed for {path}: {revert:#}");
                            }
                        }
                    }
                }
            } else {
                // Transformed, entropy-skipped, or oversized-identity file:
                // mark as a pinned resident placeholder so Explorer shows ✓
                // instead of stuck blue sync arrows, while keeping its real
                // plaintext BLAKE3 hash in the baseline.
                if cloud::is_placeholder(&target)
                    && cloud::resident_placeholder_clean_hash(&target, base.size).ok().flatten().as_deref() == Some(base.hash.as_str())
                {
                    continue;
                }
                let local = match self.w.inspect(&path, Some(&base.local_entry()), false) {
                    Ok(local) => local,
                    Err(error) => {
                        eprintln!("WPS resident retrofit skipped local inspection for {path}: {error:#}");
                        continue;
                    }
                };
                if local.kind != "file" || !base.local_matches(&local)
                    || (pending.is_some() && base.local_file_key != local.file_key) {
                    continue;
                }
                match cloud::mark_resident_synced(&target, &local) {
                    Ok(true) => {
                        updated += 1;
                        println!("IN-SYNC RETROFIT RESIDENT {path}");
                    }
                    Ok(false) => {}
                    Err(error) => {
                        eprintln!("WPS resident retrofit failed for {path}: {error:#}");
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
    /// O(1) root/selected-folder pending-status probe + bounded auto-heal sweep.
    /// Runs after the first clean sync on startup and periodically during idle
    /// polling. Never mutates remote state and never marks dirty/untracked files
    /// in-sync (returns `needs_resync = true` instead).
    pub fn audit_pending_sync_root(&mut self, force: bool) -> cloud::PendingAuditOutcome {
        let mut outcome = cloud::PendingAuditOutcome::default();
        if self.provider.is_none() || self.seed_only_scope.is_some() {
            return outcome;
        }
        let now = Instant::now();
        if !force && !self.pending_audit.should_run(now) {
            return outcome;
        }
        #[cfg(not(windows))]
        {
            self.pending_audit.record_clean(now);
            return outcome;
        }
        #[cfg(windows)]
        {
            if !cloud::owned_root(&self.w.root).unwrap_or(false) {
                self.pending_audit.record_clean(now);
                return outcome;
            }
            if super::local_replace_guard::require_clear(&self.db).is_err()
                || remote_namespace::require_clear(&self.db).is_err()
                || has_pending_upload_revisions(&self.db).unwrap_or(true)
            {
                self.pending_audit.record_unresolved(now);
                return outcome;
            }
            let prefixes: Vec<String> = self.roots.iter().map(|r| r.display.clone()).collect();
            let selected_dirs: Vec<PathBuf> = prefixes
                .iter()
                .filter_map(|p| self.w.path(p).ok())
                .filter(|p| p.is_dir())
                .collect();
            let Some(initial_pending) = cloud::root_or_selected_pending(&self.w.root, &selected_dirs) else {
                self.pending_audit.record_clean(now);
                return outcome;
            };
            outcome.pending_detected = true;
            let Ok(rules) = Rules::read(&self.w.state) else {
                self.pending_audit.record_unresolved(now);
                return outcome;
            };
            if let Some(provider) = self.provider.as_ref() {
                provider.force_refresh_exclusions();
                provider.refresh_outside_scope(&self.w, &prefixes, None);
                let _ = provider.reconcile_exclusions(&self.w, &prefixes, &rules);
            }
            // Bounded walk descending only into pending directories (or root).
            let mut stack: Vec<(String, PathBuf)> = Vec::new();
            for (p, _) in &initial_pending {
                if *p == self.w.root {
                    for prefix in &prefixes {
                        if let Ok(sp) = self.w.path(prefix) {
                            if sp.is_dir() && !stack.iter().any(|(_, q)| q == &sp) {
                                stack.push((prefix.clone(), sp));
                            }
                        }
                    }
                } else if let Ok(rel) = p.strip_prefix(&self.w.root) {
                    if let Some(rel_s) = rel.to_str() {
                        stack.push((rel_s.replace('\\', "/"), p.clone()));
                    }
                }
            }
            let mut visited = 0usize;
            const BUDGET: usize = 4096;
            let mut dirs_to_settle: Vec<(String, PathBuf, String)> = Vec::new();
            let mut blocked_dirs: BTreeSet<String> = BTreeSet::new();
            let mark_ancestors_blocked = |rel: &str, blocked: &mut BTreeSet<String>| {
                let mut cur = rel;
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if !blocked.insert(parent.to_owned()) {
                        break;
                    }
                    cur = parent;
                }
            };
            let policy = self.client.transform_policy();
            while let Some((rel_dir, abs_dir)) = stack.pop() {
                if visited >= BUDGET {
                    outcome.needs_resync = true;
                    break;
                }
                let Ok(entries) = fs::read_dir(&abs_dir) else {
                    continue;
                };
                if let Ok(dmeta) = fs::symlink_metadata(&abs_dir) {
                    if dmeta.is_dir() && !dmeta.file_type().is_symlink() {
                        let key = model::file_key(&abs_dir, &dmeta);
                        if !key.is_empty() && self.is_synced_path(&rules, &rel_dir) {
                            dirs_to_settle.push((rel_dir.clone(), abs_dir.clone(), key));
                        }
                    }
                }
                for entry in entries.flatten() {
                    if visited >= BUDGET {
                        outcome.needs_resync = true;
                        break;
                    }
                    visited += 1;
                    let fname = entry.file_name();
                    if fname.to_string_lossy().eq_ignore_ascii_case(model::WORK) {
                        continue;
                    }
                    let path = entry.path();
                    let Ok(rel_os) = path.strip_prefix(&self.w.root) else { continue };
                    let Some(rel_raw) = rel_os.to_str() else { continue };
                    let rel = rel_raw.replace('\\', "/");
                    if !model::valid_path(&rel) || model::has_reserved_dot_segment(&rel) {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&path) else { continue };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if !self.is_synced_path(&rules, &rel) {
                        if let Ok(true) = cloudsync_base::platform::processor_indicators(&path, 0).map(|receipt|receipt.confirmed()) {
                            outcome.healed_badges = outcome.healed_badges.saturating_add(1);
                        }
                        if cloud::probe_pending_status(&path, false).is_pending() {
                            cloudsync_base::platform::publish_file_feedback(
                                &path,
                                cloudsync_base::platform::FileFeedback::Excluded,
                            );
                            outcome.healed_excluded = outcome.healed_excluded.saturating_add(1);
                        }
                        continue;
                    }
                    if meta.is_dir() {
                        // Once pending was detected on the root/selected folder,
                        // descend into synced subdirectories within BUDGET so
                        // pending grandchildren under an already-IN_SYNC parent
                        // folder are always discovered and healed.
                        stack.push((rel, path));
                        continue;
                    }
                    if !meta.is_file() || !Self::placeholder_eligible(&rel) {
                        continue;
                    }
                    let probe = cloud::probe_pending_status(&path, false);
                    if !probe.is_pending() {
                        continue;
                    }
                    let Some(base) = self.baseline.get(&rel).filter(|b| b.kind == "file") else {
                        // Untracked in-scope file: trigger real sync pass.
                        outcome.needs_resync = true;
                        mark_ancestors_blocked(&rel, &mut blocked_dirs);
                        continue;
                    };
                    if let Ok(Some(wps_id)) = cloud::wps_placeholder_at(&path, &rel) {
                        if wps_id.hash() == base.hash && wps_id.size == base.size {
                            if cloud::refresh_verified_item(&path) {
                                outcome.healed_files = outcome.healed_files.saturating_add(1);
                            }
                            continue;
                        }
                    }
                    if let Ok(Some(res_hash)) = cloud::resident_placeholder_clean_hash(&path, base.size) {
                        if res_hash == base.hash {
                            if cloud::refresh_verified_item(&path) {
                                outcome.healed_files = outcome.healed_files.saturating_add(1);
                            }
                            continue;
                        }
                    }
                    let Ok(inspected) = self.w.inspect(&rel, Some(&base.local_entry()), false) else {
                        outcome.needs_resync = true;
                        mark_ancestors_blocked(&rel, &mut blocked_dirs);
                        continue;
                    };
                    if !base.local_matches(&inspected) {
                        outcome.needs_resync = true;
                        mark_ancestors_blocked(&rel, &mut blocked_dirs);
                        continue;
                    }
                    if matches!(cloud::mark_resident_synced(&path, &inspected), Ok(true)) {
                        outcome.healed_files = outcome.healed_files.saturating_add(1);
                        let mask = cloudsync_base::storage_transforms::mask_from_codec_for_path(
                            &rel,
                            base.stored_codec.as_deref(),
                            false,
                            false,
                            false,
                        );
                        if matches!(cloudsync_base::platform::processor_indicators(&path, mask).map(|receipt|receipt.confirmed()), Ok(true)) {
                            outcome.healed_badges = outcome.healed_badges.saturating_add(1);
                        }
                    } else {
                        outcome.needs_resync = true;
                        mark_ancestors_blocked(&rel, &mut blocked_dirs);
                    }
                }
            }
            if let Some(provider) = self.provider.as_ref() {
                dirs_to_settle.sort_by(|a, b| b.0.matches('/').count().cmp(&a.0.matches('/').count()));
                for (rel_dir, abs_dir, key) in dirs_to_settle {
                    if blocked_dirs.contains(&rel_dir) {
                        continue;
                    }
                    if provider.directories.force_settle(&rel_dir, &abs_dir, &key).is_ok() {
                        outcome.healed_dirs = outcome.healed_dirs.saturating_add(1);
                    }
                    let dir_mask = policy
                        .as_ref()
                        .and_then(|p| p.resolve_directory(&rel_dir).ok())
                        .map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false))
                        .unwrap_or(0);
                    if matches!(cloudsync_base::platform::processor_indicators(&abs_dir, dir_mask).map(|receipt|receipt.confirmed()), Ok(true)) {
                        outcome.healed_badges = outcome.healed_badges.saturating_add(1);
                    }
                }
            }
            if let Some(remaining) = cloud::root_or_selected_pending(&self.w.root, &selected_dirs) {
                outcome.remaining_pending = remaining
                    .into_iter()
                    .map(|(p, _)| {
                        p.strip_prefix(&self.w.root)
                            .ok()
                            .and_then(Path::to_str)
                            .map(|s| if s.is_empty() { ".".to_owned() } else { s.replace('\\', "/") })
                            .unwrap_or_else(|| ".".to_owned())
                    })
                    .collect();
                self.pending_audit.record_unresolved(now);
            } else {
                self.pending_audit.record_healed(now);
            }
            cloud::emit_pending_audit_notice("wps", &outcome);
            outcome
        }
    }

    fn reconcile_pin_states(&mut self) {
        if self.provider.is_none() {
            return;
        }
        // A background callback may have failed the account witness after the
        // last pass, or a namespace transaction may remain unresolved.
        // Do not initiate local residency changes on that stale authority.
        if super::local_replace_guard::require_clear(&self.db).is_err() || self.client.check_bound_sync_session().is_err() || remote_namespace::require_clear(&self.db).is_err() {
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
    pub fn seed_only_failure_payload(&self,error:&anyhow::Error)->serde_json::Value{seed_only_failure_json(error,self.seed_only_diag_phase,self.seed_only_diag_revision)}
    /// Existing-only ordinary workspace admission for explicit observed-original
    /// recovery. No register/attach or Files-On-Demand connection is started.
    #[cfg(windows)]
    pub fn open_existing_original_restore(_root:&Path,_state:&Path,_config:&Config)->Result<Self>{
        bail!("WPS original restoration requires an explicitly verified existing family route")
    }
    #[cfg(windows)]
    pub fn open_registered_existing_original_restore(root:&Path,state:&Path,config:&Config,
        route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute)->Result<Self>{
        route.require_existing()?;
        ensure!(root.is_absolute()&&state.is_absolute()&&!Options::from_config(config)?.cloud_files,
            "WPS original restore requires existing ordinary absolute workspace");
        for p in [root,state]{cloudsync_base::managed_local_security::ordinary(p,true)?;cloudsync_base::managed_local_security::local_ntfs(p)?;}
        let work=root.join(model::WORK);cloudsync_base::managed_local_security::ordinary(&work,true)?;
        // Hold all ordinary ancestors and require existing lock/index leaves
        // before the normal exclusive Workspace opener. No new profile path.
        let mut leases=Vec::new();for p in [root,state,work.as_path()]{for a in p.ancestors().filter(|a|a.is_absolute()){leases.push(cloudsync_base::model::ordinary_directory_lease(a)?);}}
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_ATTRIBUTES,FILE_READ_DATA,FILE_SHARE_READ,FILE_SHARE_WRITE};
        let db_path=state.join("wps-sync.db");cloudsync_base::managed_local_security::ordinary(&db_path,false)?;
        let db_file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&db_path)?;
        let db_key=seed_only_source_identity(&db_file)?;seed_only_held_path_matches(&db_file,&db_path.canonicalize()?)?;
        for p in [work.join("instance.lock"),state.join("instance.lock")]{
            cloudsync_base::managed_local_security::ordinary(&p,false)?;
            let held=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_READ_DATA).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
            let _=seed_only_source_identity(&held)?;seed_only_held_path_matches(&held,&p.canonicalize()?)?;leases.push(held);
        }
        ensure!(!cloud::owned_root(root)?,"WPS original restore cannot open Cloud Filter workspace");
        let mut sync=Self::open_staged_inner_with_storage(root,state,config,None,true,cloudsync_engine::pause_hydration::Policy::Allow,None,None,true,Some(WpsFamilyAdmission::Registered(route)))?;
        // The actual Workspace's original two exclusive lock handles are
        // independently qualified against their names; retain this owner
        // plus the DB's earlier genuine read lease for the whole operation.
        sync.original_restore_lease=Some(recycle_restore::OriginalRestoreLease::retain(&sync,db_file,db_key)?);
        Ok(sync)
    }
    /// Explicit qualified original recovery, never part of normal sync planning.
    #[cfg(windows)]
    pub fn restore_observed_original(&mut self,path:&str,nonce:&str,receipt_digest:&str,execute:bool)->Result<serde_json::Value>{
        recycle_restore::restore_observed_once(self,path,nonce,receipt_digest,execute)
    }
    pub fn sync(&mut self, _force: bool) -> Result<()> {
        // A one-shot caller still needs a strict answer about all requested
        // changes. A watcher can continue polling after a reported retention.
        let (retained, retained_local) = self.sync_with_report(None, &mut retained::Live::default())?;
        ensure!(
            retained == 0,
            "WPS recursive remote directory deletion is not qualified; folder retained"
        );
        ensure!(
            retained_local == 0,
            "WPS recursive local directory deletion requires held physical identities; folder retained"
        );
        Ok(())
    }

    fn sync_with_report(&mut self, mut control: Option<&mut conflict_review::Control>, live: &mut retained::Live<'_>) -> Result<(usize, usize)> {
        if self.seed_only_scope.is_some(){
            ensure!(!self.seed_only_pass_started,"saved-seed test permits only one attempted pass");
            self.seed_only_pass_started=true;
        }
        #[cfg(windows)] if let Some(owner)=&self.seed_only_owner{
            owner.verify()?;
            ensure!(!cloud::owned_root(&self.w.root)?,"saved-seed test cannot use a Cloud Filter root");
        }
        if let Some(provider) = &self.provider {
            provider.status(1);
        }
        // Scope display is local. A slow or failed remote listing must not
        // strand items beside the selected roots in Pending Upload.
        #[cfg(windows)]
        if let Some(provider) = self.provider.as_ref() {
            let prefixes = self.roots.iter().map(|r|r.display.clone()).collect::<Vec<_>>();
            provider.refresh_outside_scope(&self.w,&prefixes,None);
        }
        let decision = control.as_mut().map(|c| c.take()).unwrap_or_default();
        let requested = control.as_mut().map(|c| c.missing.take()).unwrap_or_default();
        let local_retained_decision = control.as_mut().map(|c| c.local_retained.take()).unwrap_or_default();
        // A failed desktop pipe must never re-enable unattended CLI deletion.
        let ask_missing = cfg!(windows) && control.is_some()
            && (cloudsync_base::sync_protocol::is_event_pipe_connected() || cloudsync_base::sync_protocol::is_event_pipe_failed());
        if let Err(error) = self.reload_transforms_if_changed() {
            eprintln!("WPS transform reload skipped: {error:#}");
        }
        self.discovered_codecs = cloudsync_base::storage_transforms::DiscoveredCodecs::load(&self.w.state);
        self.header_probes_left = 8;
        let mut report = PassReport { ask_missing, ..PassReport::default() };
        let mut result = self.sync_pass(&mut report, &requested, &decision, &local_retained_decision, live);
        if result.is_ok() && report.refresh_after_repair {
            // Resume ordinary planning with fresh snapshots after a decision.
            let empty_local_retained = cloudsync_base::sync_decision::LocalRetainedDecision::default();
            report = PassReport { ask_missing, ..PassReport::default() };
            result = self.sync_pass(&mut report, &retained::Request::default(), &decision, &empty_local_retained, live);
        }
        if self.seed_only_scope.is_none() {
            let refused=self.client.take_part_rejections();
            cloudsync_base::transfer::backoff::pressure(cloudsync_base::transfer::backoff::Axis::UploadParts,refused as usize);
            let serial=self.client.serial_block_uploads();
            if self.announced_serial_parts!=serial {
                use cloudsync_base::transfer::{Capabilities,Method};
                self.announced_serial_parts=serial;
                Capabilities{files:true,
                    upload:if serial {Method::PartContention} else {Method::NewParts},
                    download:if self.client.transform_active(){Method::Stream}else{Method::VerifiedRanges}}.publish();
            }
        }
        let count = report.missing_items.len();
        let local_retained_count = report.local_retained_dirs.len();
        let mut uploads = BTreeSet::new();
        if result.is_err() && self.seed_only_scope.is_none(){
            // Keep diagnostic reads independent of the original failure.
            if let Ok(mut stmt)=self.db.prepare("SELECT path,size,id FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL ORDER BY rowid DESC LIMIT 20"){
                if let Ok(rows)=stmt.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,String>(2)?))){
                    for (path,size,id) in rows.flatten(){
                        if model::valid_path(&path){
                            report.blocking_paths.insert(path.clone());
                            Self::activity(&path,"wps-pending-upload",cloudsync_base::sync_protocol::ItemKind::File,size);
                            if id.len()==32 && id.bytes().all(|b| b.is_ascii_hexdigit()) { uploads.insert(id); }
                        }
                    }
                }
            }
        }
        #[cfg(windows)]
        if self.provider.is_some(){
            let tree=self.issue_tree.get_or_insert_with(||{
                self.db.query_row("SELECT value FROM wps_meta WHERE key='explorer_parent_claims_v1'",[],|row|row.get::<_,String>(0))
                    .ok().and_then(|raw|serde_json::from_str(&raw).ok()).unwrap_or_default()
            });
            let issues=report.conflicts.keys().map(|name|(name.as_str(),false))
                .chain(report.retry_paths.iter().map(|name|(name.as_str(),false)))
                .chain(report.missing_items.keys().map(|name|(name.as_str(),false)))
                .chain(report.local_retained_dirs.keys().map(|name|(name.as_str(),false)))
                .chain(report.blocking_paths.iter().map(|name|(name.as_str(),true)));
            if tree.project(&self.w.root,issues,result.is_ok()){
                if let Ok(data)=serde_json::to_string(tree){
                    let _=self.db.execute("INSERT INTO wps_meta(key,value) VALUES('explorer_parent_claims_v1',?1)
                        ON CONFLICT(key) DO UPDATE SET value=excluded.value",[data]);
                }
            }
        }
        if let Some(control) = control {
            control.publish(report.conflicts);
            control.missing.publish(retained::Request { targets: report.missing_items, uploads, removals: BTreeMap::new() });
            control.local_retained.publish(report.local_retained_dirs);
        }
        if result.is_ok() {
            self.reconcile_pin_states();
        }
        if let Some(provider) = &self.provider {
            provider.status(if result.is_ok() { 0 } else if result.as_ref().err().is_some_and(|e|wps_upload_is_deferred(e)){1}else{2});
        }
        result.map(|()| (count, local_retained_count))
    }

    fn sync_pass(&mut self, report: &mut PassReport, requested: &retained::Request, decision: &conflict_review::Decision,
        local_retained_decision: &cloudsync_base::sync_decision::LocalRetainedDecision, live: &mut retained::Live<'_>) -> Result<()> {
        super::local_replace_guard::require_sync_clear(&self.db)?;
        cloudsync_base::sync_protocol::emit_sync_start();
        self.client.check_bound_sync_session()?;
        self.w.verify()?;
        if self.seed_only_scope.is_none(){self.settle_observed_folder_move()?;}
        remote_namespace::require_clear(&self.db)?;
        // Before the scan, so that the plan sees the finished file.
        #[cfg(windows)]
        if self.seed_only_scope.is_none(){self.settle_open_replacements()?;}
        if self.seed_only_scope.is_none(){self.settle_replaced_versions()?;}else{self.refresh_pending_retained()?;}
        let delete_intent=remote_delete::Intent::load(&self.db)?;
        let original_tombstones=remote_original_receipt::has_deleted(&self.db)?;
        ensure!(delete_intent.is_none()||self.seed_only_scope.is_none(),"pending WPS deletion requires ordinary reconciliation");
        let mut recycle=LocalRecycleShield::load(&self.db)?;
        recycle.project_baseline(&self.baseline)?;
        ensure!(!recycle.active()||(self.seed_only_scope.is_none()&&self.provider.is_none()),
            "WPS local recycle journal requires ordinary non-placeholder reconciliation");
        let rules = Rules::read(&self.w.state)?;
        // Seed-only requires the selected existing ordinary directory to stay
        // pinned through snapshot, publication and receipt.
        #[cfg(windows)]
        let _seed_selected_child_lease=if self.seed_only_scope.is_some(){
            let selected=self.roots.first().context("saved-seed root unavailable")?;
            let path=self.w.path(&selected.display)?;
            Some(self.seed_only_owner.as_ref().context("saved-seed owner unavailable")?.hold_seed_only_child_directory(&path)?)
        }else{None};
        // Baseline rows for excluded/hidden paths are dropped before planning:
        // excluded cloud items stay untouched and future inclusion starts from
        // a clean local-vs-remote comparison rather than stale metadata.
        if self.seed_only_scope.is_some(){
            self.seed_only_local_admission()?;
            self.seed_only_snapshot()?;
        }else if delete_intent.is_none()&&!original_tombstones&&!recycle.active(){self.prune_unsynced_baseline(&rules,&recycle)?;}
        // Always finish a full, consistent snapshot before planning. Paginated
        // listings are terminal-only, so a truncated listing can never be
        // interpreted as remote deletions.
        let mut remote=if self.seed_only_scope.is_some(){self.seed_only_snapshot()?}else{self.remote_snapshot(&rules, &mut report.filtered_directories).context("enumerate WPS drive")?};
        let mut observed = live.begin(report.ask_missing && self.options.delete_remote);
        let (mut local,scan_deferred) = self.scan_local(&rules).context("scan local WPS workspace")?;
        let mut scan_error:Option<anyhow::Error>=None;
        for (name,error) in scan_deferred{
            report.scan_deferred_paths.insert(name.clone());
            // A temporarily unreadable symbolic link can project as either
            // logical extension; protect both names, never infer deletion.
            report.scan_deferred_paths.insert(format!("{name}.strm"));
            report.scan_deferred_paths.insert(format!("{name}.strma"));
            report.retry_paths.insert(name.clone());report.protect_ancestors(&name);
            if scan_error.is_none(){scan_error=Some(anyhow::Error::from(error).context(format!("WPS local scan deferred: {name}")));}
        }
        let complete_scan=scan_error.is_none();
        if complete_scan{live.snapshot(&mut observed, &local, &self.baseline);}
        // A reviewed destructive or recovery transaction needs a complete
        // snapshot; do not consume intent or synthesize absent receipts.
        if !complete_scan && (self.seed_only_scope.is_some() || delete_intent.is_some() || recycle.active() ||
            original_tombstones || retained::has_active(&self.db)? || remote_original_receipt::has_receipts(&self.db)? ||
            !requested.targets.is_empty() || !requested.removals.is_empty() || !requested.uploads.is_empty()){
            return Err(scan_error.take().expect("deferred scan"));
        }
        #[cfg(debug_assertions)]
        if complete_scan{probe_pair::check_snapshot(&local, &remote, &self.baseline)?;}
        let delete_pending=if let Some(intent)=&delete_intent{
            intent.reconcile(self,&rules,&remote,&mut recycle)?
        }else{false};
        // Explicit automatic recovery is separate from ordinary planning: no
        // UploadNew fallback and no use of the snapshot after a restore.
        #[cfg(windows)] if self.restore_returned_original&&original_tombstones&&delete_intent.is_none()&&!recycle.active(){
            if recycle_restore::restore_detected_tombstone_once(self,&local,&remote)?{
                return Err(super::startup::reconciliation_required("WPS returned original verified and baseline restored; start a fresh observation before ordinary sync"));
            }
        }
        if complete_scan {
            remote_original_receipt::protect_returned(&self.db,&self.baseline,&local,&remote,&mut recycle)?;
            recycle.project_current(&local,&remote)?;
            recycle.seal_topology(&self.baseline,&local,&remote,&self.roots)?;
        }
        // Active intent must first protect current aliases and unproved parent
        // topology; no excluded old baseline may be pruned before this seal.
        // Absent/empty exact journal retains original earlier pruning order.
        if delete_intent.is_some()||original_tombstones||recycle.active(){self.prune_unsynced_baseline(&rules,&recycle)?;}
        let recovering = if complete_scan&&self.seed_only_scope.is_none() {
            retained::prepare(&self.db, &requested.targets, &self.baseline, &remote, &local)?
        } else {
            BTreeSet::new()
        };
        if !recovering.is_empty() && (delete_pending || recycle.active()) {
            return Err(super::startup::reconciliation_required("WPS folder recovery awaits deletion reconciliation"));
        }
        if !requested.removals.is_empty() {
            if report.ask_missing && recovering.is_empty() && !delete_pending && delete_intent.is_none()
                && !recycle.active() && !original_tombstones {
                // Every selected object has its own single-use intent.
                // An uncertain outcome ends the batch and is never replayed.
                for (path, target) in &requested.removals {
                    if !cloudsync_base::sync_protocol::is_event_pipe_connected() || super::startup::desktop_stop_requested()? {
                        break;
                    }
                    self.remove_reviewed(path, target, &remote, &local, &report.filtered_directories, &rules)?;
                }
            }
            report.refresh_after_repair = true;
            return Ok(());
        }
        // Something here is open in another program. Only what depends on it waits too.
        let mut in_use:Option<anyhow::Error>=None;
        let recheck_failure=if complete_scan&&self.seed_only_scope.is_none() {
            let failure=self.recheck_pending_uploads(&mut local,&remote,&recycle,&requested.uploads)?;
            if recovering.is_empty() {
                if !recycle.active() && !delete_pending && delete_intent.is_none() && !original_tombstones {
                    in_use=self.reconcile_folder_moves(&mut local,&mut remote,report).context("reconcile WPS folder moves")?;
                }
                observed.retain(|path|!scan_hold_intersects(&report.scan_deferred_paths,path));
                let waiting=self.reconcile_file_renames(&mut local,&mut remote,&mut recycle,report).context("reconcile WPS renames")?;
                in_use=in_use.or(waiting);
            }
            failure
        }else{None};
        if complete_scan && !observed.is_empty() && recovering.is_empty() && !delete_pending && delete_intent.is_none()
            && !recycle.active() && !original_tombstones && !self.track_original_recovery
            && !remote_original_receipt::has_receipts(&self.db)? {
            self.propagate_observed_removals(observed, &mut remote, &local, &report.filtered_directories, &rules)?;
        }
        #[cfg(windows)]
        if complete_scan && self.seed_only_scope.is_none() && recovering.is_empty() && !recycle.active()
            && !delete_pending && delete_intent.is_none() && !original_tombstones {
            self.rebind_detached_copies(&local,&remote,&rules)?;
        }
        let (mut actions,pending_bookkeeping)=if let Some(scope)=self.seed_only_scope.as_ref(){
            let path=format!("{}/{}",self.roots[0].display,scope.name);
            ensure!(self.is_synced_path(&rules,&path)&&local.keys().all(|p|p==&path),"saved-seed synthetic item excluded or local scope changed");
            if scope.remote.is_none(){
                ensure!(local.get(&path).is_some_and(|e|e.kind=="file")&&!remote.contains_key(&path),"saved-seed initial upload admission changed");
                (vec![Action::UploadNew{path}],false)
            }else{
                ensure!(!local.contains_key(&path)&&remote.get(&path).is_some_and(|n|n.kind=="file"),"saved-seed download admission changed");
                (vec![Action::DownloadFile{path}],false)
            }
        } else if !recovering.is_empty() {
            (self.missing_folder_actions(&recovering, &local, &remote)?, false)
        } else {
            self.load_due_reconcile_paths(&rules);
            self.plan(&local,&remote,&recycle,report,local_retained_decision).context("plan WPS actions")?
        };
        if complete_scan && report.ask_missing && recovering.is_empty() && self.seed_only_scope.is_none() {
            self.review_file_conflicts(&mut actions,&local,&remote,report,decision)?;
        }
        #[cfg(debug_assertions)]
        probe_pair::check_plan(&actions)?;
        #[cfg(windows)]
        if complete_scan && self.seed_only_scope.is_none() && recovering.is_empty() && !recycle.active() && !delete_pending {
            self.refresh_startup_items(&mut local,&remote,&actions,report,&rules)?;
        }
        if complete_scan {
            self.empty_file_guard.prune_absent(|rel| local.contains_key(rel));
        }
        // Only planned data transfers contribute bytes. Directory metadata,
        // placeholder creation and deletes do not invent transfer progress.
        let mut explorer=ExplorerPlan::new(&self.w.root,actions.iter().filter_map(|action|{
            #[cfg(debug_assertions)]
            if probe_pair::active() { return None; }
            let path=action.path();
            let path_transformed=self.path_is_transformed(path);
            let (size,direction)=match action{
                Action::UploadNew{..}|Action::UpdateFile{..}=>(if path_transformed{None}else{Some(local.get(path)?.size)},Direction::Upload),
                Action::DownloadFile{..}=>(if path_transformed||!Self::placeholder_eligible(path){None}else{Some(remote.get(path)?.size)},Direction::Download),
                _=>return None,
            };
            Some((self.w.path(path).ok()?,(size,direction)))
        }),self.provider.is_some());
        if self.provider.is_some() && !report.conflicts.is_empty() {
            for path in report.conflicts.keys() {
                let dest=self.w.path(path)?;
                let key=local.get(path).map(|e|e.file_key.as_str());
                let witness=explorer.failure_witness(&dest,key);
                super::explorer_progress::action_failure_feedback(&self.db,&dest,witness.as_ref(),key,false);
            }
        }
        let mut failed: Option<anyhow::Error> = None;
        let mut first_deferred:Option<anyhow::Error>=scan_error;
        let mut waiting:BTreeSet<String>=BTreeSet::new();
        let mut isolated_file_errors = 0usize;
        const MAX_ISOLATED_FILE_ERRORS: usize = 64;
        // File transport is independent. Namespace, reviewed decisions and
        // journal mutations remain on the pass owner. Drain before barriers.
        let parallel=self.file_parallelism>1 && self.seed_only_scope.is_none()
            && recovering.is_empty() && !recycle.active() && !delete_pending;
        #[cfg(debug_assertions)]
        let parallel=parallel && !probe_pair::active();
        let mut window=transfers::Window::new(self.file_parallelism)?;
        let mut queue=actions.into_iter().peekable();
        let mut stopped=false;
        let mut pass_mutated=false;
        loop {
            let mut rejected=None;
            while parallel && !stopped {
                let Some(next)=queue.peek() else {break};
                let path=next.path();
                if !matches!(next,Action::UploadNew{..}|Action::UpdateFile{..}|Action::DownloadFile{..})
                    || report.conflicts.contains_key(path) || recycle.retain_baseline(path)
                    || !window.accepts(|other|transfers::independent(other,next,&local,&remote)){break;}
                let target=self.w.path(path)?;
                let planned=local.get(path);
                if matches!(next,Action::UploadNew{..}|Action::UpdateFile{..})
                    && !self.path_is_transformed(path)
                    && planned.is_some_and(|e|e.size==0)
                    && self.empty_file_guard.should_skip_zero_byte_upload(
                        path,
                        &target,
                        planned.map_or("",|e|e.file_key.as_str()),
                        0,
                        cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                    )
                {
                    let skipped=queue.next().expect("peeked transfer");
                    if self.provider.is_some() {
                        report.blocking_paths.insert(skipped.path().to_owned());
                    }
                    continue;
                }
                let progress=||explorer.begin(&target,planned.map(|e|e.file_key.as_str()),planned.is_none());
                let next=queue.next().expect("peeked transfer");
                if let Err(error)=self.submit_file(&mut window,next.clone(),&local,&remote,progress){
                    rejected=Some((next,Err(error)));
                    break;
                }
            }
            let (action,ready)=if let Some((action,outcome))=rejected{
                (action,Some(outcome))
            }else if !window.is_idle(){
                let (action,outcome)=window.receive()?;
                (action,Some(outcome))
            }else if stopped{break;}
            else if let Some(action)=queue.next(){(action,None)}
            else{break;};
            if delete_pending && matches!(action,Action::DeleteRemoteFile{..}){continue;}
            // A file-scoped upload error must not starve the
            // independent file transfers in this plan. Stop destructive or
            // topology-changing work until the next full snapshot.
            // A file in use here does not hold back what the cloud has deleted elsewhere.
            let local_removal=matches!(action,Action::DeleteLocalFile{..}|Action::DeleteLocalPlaceholder{..}|Action::DeleteLocalDir{..});
            let blocked=if local_removal&&complete_scan{failed.is_some()||scan_hold_intersects(&waiting,action.path())}
                else{failed.is_some()||first_deferred.is_some()};
            if blocked && !matches!(action,Action::UploadNew{..}|Action::UpdateFile{..}|Action::DownloadFile{..}) {
                continue;
            }
            ensure!(!recycle.retain_baseline(action.path()),"WPS recycle shield rejected stale planned action");
            if self.seed_only_scope.is_some(){self.seed_only_local_admission()?;self.seed_only_snapshot()?;}
            let label = format!("{:?}", action);
            let action_path = action.path().to_owned();
            let target=self.w.path(&action_path)?;
            let planned_local=local.get(&action_path);
            let failure_witness=explorer.failure_witness(&target,planned_local.map(|entry|entry.file_key.as_str()));
            // Directory operations can also publish retry/error flags. Keep the
            // original physical key so the successful retry can release them.
            let planned_file_key=planned_local.filter(|e|!e.file_key.is_empty()).map(|e|e.file_key.clone());
            let planned_local_size=planned_local.map(|e|e.size);
            let unchanged_upload_path=matches!(&action,Action::UploadNew{..}|Action::UpdateFile{..}).then(||action_path.clone());
            let is_file_transfer_action=matches!(&action,Action::UploadNew{..}|Action::UpdateFile{..}|Action::DownloadFile{..}|Action::UpdatePlaceholder{..}|Action::CreatePlaceholder{..});
            let namespace_removal=action.namespace_removal();
            let created_remote_dir=matches!(&action,Action::CreateRemoteDir{..});
            let created_local_dir=matches!(&action,Action::CreateLocalDir{..});
            let directory_action=created_local_dir||created_remote_dir;
            let absent_download=matches!(&action,Action::DownloadFile{..})&&!local.contains_key(&action_path);
            if !recovering.is_empty() {
                ensure!(planned_local.is_none() && matches!(action, Action::CreateLocalDir{..}
                    | Action::DownloadFile{..} | Action::CreatePlaceholder{..}), "WPS folder recovery action refused");
                self.ensure_local_unchanged(&action_path, None)?;
            }
            let mut effects = ActionEffects::default();
            if ready.is_none()
                && unchanged_upload_path.is_some()
                && !self.path_is_transformed(&action_path)
                && planned_local.is_some_and(|e|e.size==0)
                && self.empty_file_guard.should_skip_zero_byte_upload(
                    &action_path,
                    &target,
                    planned_file_key.as_deref().unwrap_or(""),
                    0,
                    cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                )
            {
                if self.provider.is_some() {
                    report.blocking_paths.insert(action_path.clone());
                }
                continue;
            }
            let reviewed=report.conflicts.contains_key(&action_path);
            if reviewed {
                self.prepare_conflict_choice(&action, &local[&action_path], &remote[&action_path])?;
            }
            let result = match ready {
                Some(outcome)=>outcome.and_then(|ready|self.complete_file(ready,action,&local,&remote,&mut effects)),
                None=>self.apply_action(action, &local, &remote,
                    ||explorer.begin(&target,planned_local.map(|entry|entry.file_key.as_str()),planned_local.is_none()),
                    &mut effects, reviewed),
            };
            if reviewed && result.is_ok() {
                report.conflicts.remove(&action_path);
                report.resolved_conflicts+=1;
            }
            let ActionEffects {
                representation_pending,
                created_feedback_id,
                retained_remote_directory,
                retained_local_directory,
            } = effects;
            if result.is_ok() && retained_remote_directory {
                explorer.finish(&target, false, None);
                report.retain_missing(&action_path, retained::Target::from_node(remote.get(&action_path)
                    .context("WPS retained directory missing from snapshot")?));
                Self::activity(&action_path, "wps-retained-remote-dir", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                continue;
            }
            if result.is_ok() && retained_local_directory {
                explorer.finish(&target, false, None);
                let le = local.get(&action_path).context("WPS retained local directory missing from scan")?;
                let base = self.baseline.get(&action_path).context("WPS retained local directory missing baseline")?;
                let info = self.local_retained_info_for(&action_path, le, base)?;
                report.local_retained_dirs.insert(action_path.clone(), info);
                report.protect_ancestors(&action_path);
                Self::activity(&action_path, "retained-local-dir", cloudsync_base::sync_protocol::ItemKind::Dir, 0);
                cloudsync_base::platform::publish_file_feedback(&target, cloudsync_base::platform::FileFeedback::Conflict);
                continue;
            }
            // Only a durable unresolved record qualifies. A request rejected
            // before any bytes were sent remains an ordinary retryable error.
            let held_upload=result.is_err() && self.seed_only_scope.is_none() && unchanged_upload_path.is_some()
                && self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE path=?1
                    AND (confirmed_id IS NULL OR confirmed_ver IS NULL))",[&action_path],|r|r.get::<_,bool>(0)).unwrap_or(false);
            // An admitted user file can become busy or change while reading.
            // No actual commit-armed/pending ambiguity is classified as
            // deferred. Keep the prior baseline and protect its ancestors.
            if !held_upload&&unchanged_upload_path.is_some()&&result.as_ref().err().is_some_and(|e|wps_upload_is_deferred(e)){
                let error=result.err().expect("deferred upload");
                explorer.finish(&target,false,None);
                report.retry_paths.insert(action_path.clone());report.protect_ancestors(&action_path);
                if error.downcast_ref::<cloudsync_base::upload_source::UploadSourceError>().is_some_and(|e|matches!(e,cloudsync_base::upload_source::UploadSourceError::Busy)){
                    cloudsync_base::upload_source::mark_waiting(&target);
                }
                waiting.insert(action_path.clone());
                if first_deferred.is_none(){first_deferred=Some(error.context(format!("WPS source upload deferred: {action_path}")));}
                continue;
            }
            if result.as_ref().err().is_some_and(|e|e.is::<cloudsync_workspace_state::transfer_intent::PendingTransferOverlap>()){
                explorer.finish(&target,false,None);
                report.retry_paths.insert(action_path.clone());report.protect_ancestors(&action_path);
                waiting.insert(action_path.clone());
                if first_deferred.is_none(){first_deferred=result.err().map(|e|e.context(format!("WPS durable target pending: {action_path}")));}
                continue;
            }
            let result=result.map_err(|error| if held_upload {
                error.context(super::startup::Fault{stage:super::startup::Stage::Synchronization,
                    code:super::startup::Code::ReconciliationRequired,metadata_type:None})
            }else{error});
            if result.is_ok() {
                if planned_file_key.is_none() && !namespace_removal {
                    live.published(&action_path, &target, self.baseline.get(&action_path));
                }
                if created_remote_dir {
                    if let Some(base) = self.baseline.get(&action_path).filter(|b| b.kind == "dir") {
                        remote.insert(action_path.clone(), RemoteNode::created(&action_path, base));
                    }
                } else if created_local_dir {
                    if let Some(base) = self.baseline.get(&action_path).filter(|b| b.kind == "dir") {
                        local.insert(action_path.clone(), Entry {
                            modified: base.local_mtime,
                            file_key: base.local_file_key.clone(),
                            ..Entry::directory()
                        });
                    }
                }
            }
            let verified_new_id=if absent_download&&result.is_ok(){created_feedback_id.as_deref()}else{None};
            explorer.finish(&target,result.is_ok(),verified_new_id);
            // Namespace-only folder changes do not necessarily invoke a
            // Cloud Filter file callback. Refresh the affected view only after
            // the existing action and its baseline have settled.
            if self.provider.is_some(){
                if directory_action&&result.is_ok(){
                    // The generic status clear only touches SyncTransferStatus.
                    // Clear the independent byte tuple for known directories too.
                    super::explorer_progress::stopped_feedback(&target,failure_witness.as_ref());
                }
                if result.is_ok() && !namespace_removal {
                    // Shell properties can survive a same-name publication.
                    // The original witness may never be rebound. Only the
                    // exact held stage committed as our new baseline gets
                    // its own witness to finish this reviewed conflict.
                    let replacement=created_feedback_id.as_deref().filter(|id| {
                        reviewed && !id.is_empty() && self.baseline.get(&action_path)
                            .is_some_and(|base|base.kind=="file"&&base.local_file_key==*id)
                    });
                    let current=replacement.and_then(|id|explorer.failure_witness(&target,Some(id)));
                    if replacement.is_some() {
                        super::explorer_progress::stopped_feedback(&target,current.as_ref());
                    }
                    super::explorer_progress::resolve_action_feedback(&self.db,&target,
                        current.as_ref().or(failure_witness.as_ref()),planned_file_key.as_deref());
                }
                let feedback=cloudsync_base::platform::FileFeedback::after_verified_action(result.is_ok(),representation_pending);
                if feedback.is_some()&&representation_pending{
                    eprintln!("WPS upload committed; Explorer representation pending.");
                }
                // A newly published absent target also requires the exact
                // stage→active identity witness before its terminal status.
                // Otherwise invalidate the view without a path-only clear.
                let observed_new_id=if absent_download&&verified_new_id.is_some(){
                    fs::symlink_metadata(&target).ok().filter(|meta|meta.is_file()&&!meta.file_type().is_symlink())
                        .map(|meta|model::file_key(&target,&meta))
                }else{None};
                let refresh_only=namespace_removal||(absent_download&&
                    !verified_creation_current(verified_new_id,observed_new_id.as_deref()));
                if let Some(path)=unchanged_upload_path.as_deref(){
                    // The terminal upload state belongs only to the unchanged
                    // local file whose original key was committed in the
                    // baseline. Never associate it with a later arrival or a
                    // new representation whose physical identity changed.
                    let prior=planned_file_key.as_deref();
                    let committed=self.baseline.get(path).filter(|e|e.kind=="file").map(|e|e.local_file_key.as_str());
                    let witness=failure_witness.as_ref().filter(|_|result.is_ok()&&unchanged_upload_feedback_key(prior,committed));
                    super::explorer_progress::verified_unchanged_upload_feedback(&target,witness,feedback);
                }else{
                    verified_action_feedback_with(&target,refresh_only,feedback,
                        cloudsync_base::platform::publish_file_feedback,cloudsync_base::platform::refresh_file);
                }
            }
            match result {
                Ok(()) => {
                    if unchanged_upload_path.is_some() {
                        self.empty_file_guard.clear_on_success(&action_path, &target);
                    }
                    pass_mutated = true;
                }
                Err(error) => {
                    let empty_wire_size = if self.path_is_transformed(&action_path) {
                        1
                    } else {
                        planned_local_size.unwrap_or(1)
                    };
                    if !held_upload
                        && self.seed_only_scope.is_none()
                        && unchanged_upload_path.is_some()
                        && self.empty_file_guard.handle_upload_error(
                            &action_path,
                            &target,
                            planned_file_key.as_deref().unwrap_or(""),
                            empty_wire_size,
                            &error,
                        )
                    {
                        if self.provider.is_some() {
                            report.blocking_paths.insert(action_path.clone());
                            super::explorer_progress::action_failure_feedback(
                                &self.db,
                                &target,
                                failure_witness.as_ref(),
                                planned_file_key.as_deref(),
                                true,
                            );
                        }
                        continue;
                    }
                    let is_permanent = super::explorer_progress::failure_state(&error)=="permanent-error";
                    let own_upload_kept = error.is::<OwnUploadKept>();
                    if self.provider.is_some(){
                        if held_upload || is_permanent {
                            report.blocking_paths.insert(action_path.clone());
                        }else{
                            report.retry_paths.insert(action_path.clone());
                        }
                        super::explorer_progress::action_failure_feedback(&self.db,&target,
                            failure_witness.as_ref(),planned_file_key.as_deref(),
                            held_upload || is_permanent);
                    }
                    if local_removal && is_open_elsewhere(&error) {
                        report.retry_paths.insert(action_path.clone());report.protect_ancestors(&action_path);
                        in_use.get_or_insert(error.context(format!("WPS sync action {label} waits until no other program uses the file")));
                        waiting.insert(action_path);
                        continue;
                    }
                    let file_failure=unchanged_upload_path.is_some() && self.seed_only_scope.is_none()
                        && (held_upload || wps365_sdk::client::is_unpublished_upload_error(&error))
                        && !wps365_sdk::client::is_auth_error(&error);
                    // OwnUploadKept is raised by a qualified conflict as
                    // well as a direct download. It is already a typed
                    // per-file retention decision, not a namespace failure.
                    // Ordinary independent siblings must continue; later
                    // destructive/topology work remains barred by failed.
                    let isolatable_item_error=self.seed_only_scope.is_none()
                        && !held_upload
                        && !wps365_sdk::client::is_auth_error(&error)
                        && (own_upload_kept || (is_file_transfer_action
                            && (is_permanent || is_transient_local_race(&error))
                            && isolated_file_errors < MAX_ISOLATED_FILE_ERRORS));
                    if isolatable_item_error && !own_upload_kept {
                        isolated_file_errors += 1;
                    }
                    if held_upload || (!file_failure && !isolatable_item_error) || failed.is_none() {
                        failed=Some(error.context(format!("WPS sync action {label}")));
                    }
                    if !file_failure && !isolatable_item_error {stopped=true;}
                }
            }
        }
        if pass_mutated || !self.active_reconcile_jobs.is_empty() {
            self.badges_dirty = true;
        }
        if let Some(error) = failed.or(first_deferred).or(in_use) {
            #[cfg(windows)]
            {
                for remaining in queue {
                    report.protect_ancestors(remaining.path());
                }
                drop(explorer);
                self.settle_verified_directories(&rules, &local, &remote, report);
                self.publish_preprocessor_badges(&rules, &local);
            }
            bail!(error);
        }
        if !recovering.is_empty() {
            retained::finish(&self.db)?;
            report.refresh_after_repair = true;
            return Ok(());
        }
        if delete_pending{return Err(super::startup::reconciliation_required("Unconfirmed WPS deletion requires reconciliation; original retained and request not repeated"));}
        if pending_bookkeeping || (self.seed_only_scope.is_none() && has_pending_upload_revisions(&self.db)?) {
            if self.provider.is_some() && !recycle.active() && self.seed_only_scope.is_none() {
                let pending = upload_confirmation::UploadTargets::load(&self.db)?;
                if !pending.is_empty() {
                    self.retrofit_in_sync_placeholders(&rules, &remote, Some(&pending))?;
                }
            }
            let reason="Unconfirmed WPS upload requires reconciliation; related baseline bookkeeping retained";
            if let Some(error)=recheck_failure {
                return Err(error.context(super::startup::Fault{stage:super::startup::Stage::Synchronization,
                    code:super::startup::Code::ReconciliationRequired,metadata_type:None}).context(reason));
            }
            return Err(super::startup::reconciliation_required(reason));
        }
        if recycle.active(){return Err(super::startup::reconciliation_required("WPS local recycle intent requires qualified recovery; related targets retained"));}
        #[cfg(windows)] if self.track_original_recovery{remote_original_receipt::capture_pass(self,&rules)?;}
        if self.seed_only_scope.is_some(){
            self.seed_only_diag_phase=SeedOnlyDiagnosticPhase::FinalVerify;
            let scope=self.seed_only_scope.as_ref().expect("checked seed-only scope");
            let r=&self.roots[0];let path=format!("{}/{}",r.display,scope.name);
            let baseline=self.baseline.get(&path).context("saved-seed test completion baseline unavailable")?;
            ensure!(baseline.kind=="file"&&baseline.remote_id>0&&baseline.fver>0&&baseline.group_id==r.group_id&&
                baseline.parent_id==r.folder_id&&baseline.remote_name==scope.name,"saved-seed test completion identity unavailable");
            let known=SeedOnlyScope::new_with_storage_policy(scope.name.clone(),Some(baseline.remote_id),Some(baseline.fver),None,scope.approved_authorities.clone(),scope.allow_provider_signed_storage)?;
            let (observed,_)=known.observe(&self.client,r.group_id,r.folder_id)?;
            seed_only_require_same_root(r,&observed)?;
            let download=if scope.remote.is_some(){
                let (bytes,hash)=self.seed_only_download_witness.as_ref().context("saved-seed complete HTTP download witness unavailable")?;
                ensure!(*bytes==baseline.size&&hash==&baseline.hash,"saved-seed held download receipt differs from baseline");
                let held=self.seed_only_download_held.as_mut().context("saved-seed final physical download unavailable at result")?;
                let _=held.entry(&self.w.path(&path)?,hash,*bytes)?;
                // download_stored returns only after a real full HTTP 200,
                // stream-to-EOF, exact advertised length (if present), hash,
                // flush and sync. Transforms are disabled in this mode.
                Some(serde_json::json!({"http_status":200,"bytes":bytes,"blake3":hash}))
            }else{
                let original=self.seed_only_upload_original.as_mut().context("saved-seed original physical hold unavailable at result")?;
                original.verify(&self.w.path(&path)?,&baseline.hash,baseline.size)?;
                let revision=baseline.upload_revision.as_ref().context("saved-seed final upload revision unavailable")?;
                ensure!(revision.hash==baseline.hash&&revision.size==baseline.size,"saved-seed final upload revision mismatch");
                self.verify_seed_only_metadata_revision(revision)?;
                None
            };
            println!("WPS SEED ONLY RESULT {}",serde_json::json!({"remote_count":1,"file_id":baseline.remote_id,"version":baseline.fver,
                "name":scope.name,"scope_digest":scope.expected_scope_digest.as_deref().context("saved-seed scope receipt unavailable")?,
                "operation":if scope.remote.is_some(){"download"}else{"upload"},"local_bytes":baseline.size,"local_blake3":baseline.hash,"download":download}));
        }else{self.retrofit_in_sync_placeholders(&rules,&remote,None)?;}
        #[cfg(windows)]
        {
            drop(explorer);
            self.settle_verified_directories(&rules, &local, &remote, report);
            self.publish_preprocessor_badges(&rules, &local);
        }
        if !self.active_reconcile_jobs.is_empty() {
            let done = std::mem::take(&mut self.active_reconcile_jobs);
            self.active_reconcile_paths.clear();
            let _ = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::complete_jobs(&self.w.state, &done);
        }
        let (files, bytes): (u64, u64) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CAST(json_extract(data,'$.size') AS INTEGER)),0) FROM wps_base WHERE json_extract(data,'$.kind')='file'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // Explicit zero releases a previous warning. Never emit a completion
        // summary before checking pending uploads, deletes and local recovery.
        let held_files = report.missing_items.values().filter(|t| t.file).count();
        let extra = serde_json::json!({
            "retained_remote_directories": report.missing_items.len() - held_files,
            "retained_remote_files": held_files,
            "retained_local_directories": report.local_retained_dirs.len(),
            "file_conflicts": report.conflicts.len(),
            "resolved_file_conflicts": report.resolved_conflicts,
        });
        cloudsync_base::sync_protocol::emit_sync_summary(files, bytes, Some(&extra));
        Ok(())
    }

    /// Download every online-only file through the live WPS provider, then
    /// disconnect Cloud Filter and remove the sync-root registration. Local
    /// files and edits are preserved. When the root is no longer registered
    /// this is a no-op; it never guesses a foreign sync root.
    pub fn detach(&mut self) -> Result<()> {
        ensure!(self.seed_only_scope.is_none(),"saved-seed test cannot detach or restore a Cloud Filter root");
        let reject=cloudsync_engine::pause_hydration::Controller::initial(self.pause_hydration,&self.w.state)?;
        self.detach_with_pause_hydration(reject)
    }
    fn detach_with_pause_hydration(&mut self,reject:bool)->Result<()> {
        require_resolved_journals(&self.db)?;
        let root = self.w.root.clone();
        let config=if let Some(path)=self.reloader.storage_path(){
            Config::read(path)?
        }else{self.family_config.clone()};
        self.processor_family.require_config(&config)?;
        let transition=self.processor_family.begin_configured_detach(&self.w,&config)?;
        if self.provider.is_none() && !cloud::owned_root(&root)? {
            cloud::finish_machine_terminal_if_plain(&root)?;
            if let Some(transition)=transition{transition.commit(&self.w,&self.processor_family,&config)?;}
            return Ok(())
        }
        if self.provider.is_none() {
            self.provider = Some(WpsCloud::start_with_pause_hydration_and_state(&root,self.client.clone(),reject,Some(self.w.state.clone())).context("connect WPS Files On-Demand provider for detach")?);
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
        if let Some(transition)=transition{transition.commit(&self.w,&self.processor_family,&config)?;}
        Ok(())
    }

    fn has_local_change_for_scan(&self, scan: cloudsync_base::observer::Scan) -> bool {
        use cloudsync_base::observer::Scan;
        match scan {
            Scan::Unchanged => false,
            Scan::Full(_) => true,
            Scan::Paths(paths) => {
                let Ok(rules) = Rules::read(&self.w.state) else { return true; };
                // Update every affected root sibling before the first
                // in-scope change can return early. A scope-only event must
                // never start a listing or admit a file to the sync plan.
                #[cfg(windows)]
                if let Some(provider)=self.provider.as_ref().filter(|_|paths.keys().any(|p|!p.contains('/'))) {
                    let prefixes = self.roots.iter().map(|r|r.display.clone()).collect::<Vec<_>>();
                    let _capture=rules.publish_shell_scope(&self.w.state,Some(&prefixes));
                    provider.refresh_outside_scope(&self.w,&prefixes,Some(&paths));
                }
                for (path, _structural) in paths {
                    if !self.is_synced_path(&rules, &path) {
                        continue;
                    }
                    let Ok(full) = self.w.path(&path) else { return true; };
                    let is_root_dir = self.roots.iter().any(|r| r.display == path);
                    match fs::symlink_metadata(&full) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if is_root_dir || self.baseline.contains_key(&path) {
                                return true;
                            }
                        }
                        Err(_) => return true,
                        Ok(meta) => {
                            if meta.is_dir() {
                                if !is_root_dir && !self.baseline.get(&path).is_some_and(|b| b.kind == "dir") {
                                    return true;
                                }
                            } else {
                                let Some(base) = self.baseline.get(&path) else { return true; };
                                if base.kind != "file" {
                                    return true;
                                }
                                match self.w.inspect_by_time(&path, &base.local_entry()) {
                                    Ok(entry) if base.local_matches(&entry) => {}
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

    #[cfg(windows)]
    fn start_checksum_policy_owner(&self)->Option<cloudsync_engine::owner_control_ipc::OwnerControlQueue>{
        let storage=self.owner_policy_storage.as_deref()?;
        if self.seed_only_scope.is_some()||self.reloader.storage_path()!=Some(storage)||self.options.cloud_files!=self.provider.is_some(){return None}
        let host=self.processor_family.owner_control_host(&self.w,&self.family_config,"wps",self.options.cloud_files).ok()?;
        // The WPS idle loop already services its control boundary every 250ms.
        // No new wake/scan, timer, or per-file provider request for this mailbox.
        cloudsync_engine::owner_control_ipc::OwnerControlQueue::start_policy(host).ok()
    }
    #[cfg(windows)]
    fn service_checksum_policy_owner(&self,queue:&mut Option<cloudsync_engine::owner_control_ipc::OwnerControlQueue>){
        use cloudsync_engine::owner_control_ipc::{PolicyEditWire,PolicyResult};
        let Some(queue)=queue.as_mut()else{return};
        queue.service_policy(|command|{
            if !matches!(&command.edit,PolicyEditWire::ObserveChecksumCompatibility|PolicyEditWire::SetChecksumCompatibility{..})
                ||command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
            let actual=(||->Result<_>{
                let storage=self.owner_policy_storage.as_deref().context("WPS normal registered policy owner absent")?;
                ensure!(self.seed_only_scope.is_none()&&self.reloader.storage_path()==Some(storage)&&
                    self.options.cloud_files==self.provider.is_some(),"WPS live policy owner mode changed");
                self.w.require_exclusive_owner()?;
                // Common exact read-only config/owner seal precedes any account GET.
                cloudsync_engine::external_config_edit_native::observe_qualification_config_seal(storage,&self.w,&self.processor_family,&self.family_config)?;
                let saved:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
                let (userid,companyid)=self.client.observe_bound_sync_account_ids()?;
                let scope=qualify_checksum_scope(userid,companyid,&self.options.scope,&self.roots,&saved)?;
                Ok((storage,scope))
            })();
            let Ok((storage,scope))=actual else{return PolicyResult::HeldBeforeAttempt};
            // No WPS-specific write or split enable. All policy validation,
            // revision CAS, readback and pending-evidence guards stay common.
            let result=cloudsync_engine::workspace_policy_binding::service_owned_checksum_preference(
                &self.w,&self.processor_family,storage,&self.family_config,&scope,&command);
            if self.client.check_bound_sync_session().is_err(){
                return if matches!(&command.edit,PolicyEditWire::SetChecksumCompatibility{..}){PolicyResult::UnknownAfterAttempt}else{PolicyResult::HeldBeforeAttempt};
            }
            result
        });
    }

    pub fn run(&mut self, interval: Duration) -> Result<()> {
        ensure!(self.seed_only_scope.is_none(),"saved-seed test cannot start a continuous watcher");
        ensure!(!interval.is_zero(), "invalid interval");
        #[cfg(windows)]
        let mut checksum_owner=self.start_checksum_policy_owner();
        let (local_tx, mut local_rx) = cloudsync_base::observer::wake_channel();
        let observer = match cloudsync_base::observer::Observer::start(&self.w.root, move || {
            let _ = local_tx.try_send(());
        }) {
            Ok(o) => Some(o),
            Err(error) => {
                eprintln!("WPS local filesystem watcher unavailable ({error:#}); using interval polling");
                None
            }
        };
        let mut consecutive_errors = 0u32;
        let mut startup_succeeded=false;
        let mut paused = false;
        let mut hydration=cloudsync_engine::pause_hydration::Controller::new(self.pause_hydration);
        let controls = cloudsync_base::sync_runtime::ControlFiles::new(&self.w.state);
        let mut repair = conflict_review::Control::default();
        let mut auto_repair = cloudsync_base::sync_autorepair::AutoRepair::new("wps", self.w.state.clone());
        let mut live = retained::Live::new(observer.as_ref().filter(|_| self.options.delete_remote));
        let selected_groups: BTreeSet<i64> = self.roots.iter().map(|r| r.group_id).collect();
        // WPS's native change status is only a wake-up hint; the full v5 listing
        // remains authoritative. Poll no faster than every 5s or slower than 15s.
        let event_poll = interval.min(Duration::from_secs(15)).max(Duration::from_secs(5));
        let mut event_cursor: Option<BTreeMap<i64, i64>> = None;
        let mut events_warned = false;
        loop {
            if super::startup::desktop_stop_requested()?{return Ok(())}
            if controls.take_stop()? {
                return Ok(());
            }
            let observation=hydration.refresh(&self.w.state,self.provider.is_some(),|reject|match &self.provider{Some(c)=>c.set_pause_hydration_reject(reject),None=>Ok(())})?;
            if observation.paused != paused {
                live.reset();
                cloudsync_base::sync_protocol::emit_sync_paused(observation.paused);
                paused = observation.paused;
            }
            if controls.take_detach()? {
                cloudsync_base::sync_protocol::emit_detach_start();
                match self.detach_with_pause_hydration(observation.reject_new_fetch) {
                    Ok(()) => {
                        cloudsync_base::sync_protocol::emit_detach_ok();
                        return Ok(());
                    }
                    Err(error) => {
                        cloudsync_base::sync_protocol::emit_detach_error(&super::startup::public_watch_failure(super::startup::Stage::CloudProvider,&error));
                        if !observation.reject_new_fetch||self.provider.is_none(){return Err(error);}
                    }
                }
            }
            #[cfg(windows)]
            self.service_checksum_policy_owner(&mut checksum_owner);
            let mut synced = false;
            if !paused {
                #[cfg(windows)]
                if let Some(provider)=&self.provider{provider.maintain_search_index();}
                controls.take_sync(paused)?;
                local_rx.clear();
                if let Some(obs) = &observer {
                    let _ = obs.take(false);
                }
                let mut outcome = self.sync_with_report(Some(&mut repair), &mut live);
                let mut auto_retries = 0u32;
                while let Err(ref error) = outcome {
                    if auto_retries >= 3 || (wps_upload_is_deferred(&error)&&!error.downcast_ref::<super::startup::Fault>().is_some_and(|f|f.code==super::startup::Code::ReconciliationRequired)) {
                        break;
                    }
                    let decision = auto_repair.plan(error);
                    let delay = match decision {
                        cloudsync_base::sync_autorepair::RepairDecision::RetryAfter { kind, delay } => {
                            match kind {
                                cloudsync_base::sync_autorepair::ErrorKind::AuthExpired => {
                                    let _ = self.client.refresh_session();
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::StaleRemoteCursor
                                | cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                                | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                                | cloudsync_base::sync_autorepair::ErrorKind::TransientRemoteNotFound
                                | cloudsync_base::sync_autorepair::ErrorKind::MultipartOrUploadContention => {
                                    event_cursor = None;
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging => {
                                    let _ = self.db.busy_timeout(Duration::from_secs(5));
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::ConfigOrTransformDrift => {
                                    if let Some(path) = self.reloader.storage_path().map(Path::to_path_buf) {
                                        if let Ok(mut cfg) = Config::read(&path) {
                                            self.processor_family.require_config(&cfg)?;
                                            // An ordinary family-owned workspace cannot use the old
                                            // unqualified index-only external-config rewrite. The
                                            // owned shared repair transaction is a separate capability.
                                            eprintln!("WPS config repair requires owned external-config intent; no legacy rewrite");
                                        }
                                    }
                                    let _ = self.reload_transforms_if_changed();
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::CloudProviderOrShellDrift => {
                                    self.badges.clear();
                                    self.badges_dirty = true;
                                    #[cfg(windows)]
                                    { self.startup_refresh = None; }
                                }
                                cloudsync_base::sync_autorepair::ErrorKind::UploadCommitPending => {
                                    // Read-only reconciliation retry; never replays commit-armed uploads.
                                    event_cursor = None;
                                }
                                _ => {}
                            }
                            delay
                        }
                        cloudsync_base::sync_autorepair::RepairDecision::BackoffWithPressure { .. } => {
                            event_cursor = None;
                            break;
                        }
                        cloudsync_base::sync_autorepair::RepairDecision::Escalate { .. } => break,
                    };
                    auto_retries += 1;
                    if super::startup::desktop_stop_requested()? || controls.stop_path().exists() || controls.detach_path().exists() {
                        break;
                    }
                    cloudsync_transfer_io::sleep(delay);
                    local_rx.clear();
                    if let Some(obs) = &observer {
                        let _ = obs.take(false);
                    }
                    outcome = self.sync_with_report(Some(&mut repair), &mut live);
                }
                match outcome {
                    Ok(_) => {
                        consecutive_errors = 0;
                        auto_repair.record_ok();
                        let first_clean = !startup_succeeded;
                        synced = true;
                        startup_succeeded=true;
                        cloudsync_base::sync_protocol::emit_sync_ok();
                        if first_clean {
                            let _ = self.audit_pending_sync_root(true);
                        }
                    }
                    Err(error) if wps_upload_is_deferred(&error)&&!error.downcast_ref::<super::startup::Fault>().is_some_and(|f|f.code==super::startup::Code::ReconciliationRequired)=>{
                        // Not a repair fault, not a successful/clean whole pass.
                        event_cursor=None;consecutive_errors=0;
                        cloudsync_base::upload_source::emit_sync_deferred();
                    }
                    Err(error) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        event_cursor = None;
                        if let Some(diag) = wps365_sdk::client::upload_ticket_fault_diagnostic(&error) {
                            eprintln!(
                                "WPS sync cycle error (consecutive={}, category=upload-ticket-rejected, detail={diag})",
                                consecutive_errors
                            );
                        } else if let Some(diag) = sync_error_safe_detail(&error) {
                            eprintln!(
                                "WPS sync cycle error (consecutive={}, category={}, detail={diag})",
                                consecutive_errors,
                                sync_error_category(&error)
                            );
                        } else {
                            eprintln!(
                                "WPS sync cycle error (consecutive={}, category={})",
                                consecutive_errors,
                                sync_error_category(&error)
                            );
                        }
                        let base_state = super::explorer_progress::failure_state(&error);
                        let state = if base_state == "permanent-error" {
                            base_state
                        } else if cloudsync_base::sync_autorepair::is_offline_sync_error(&error) {
                            "offline"
                        } else {
                            base_state
                        };
                        let msg = if !startup_succeeded {
                            let fault=super::startup::retry_failure(&error);
                            if error.is::<OwnUploadKept>()||error.is::<FolderMoveUnconfirmed>(){super::startup::public_watch_failure(fault.stage,&error)}else{fault.to_string()}
                        } else {
                            super::startup::public_watch_failure(super::startup::Stage::Synchronization, &error)
                        };
                        cloudsync_base::sync_protocol::emit_classified_sync_error(state, sync_recovery_category(&error), &msg);
                    }
                }
            }
            // The completed pass is settled. Do not start a new advisory read
            // if the paired desktop stop arrived while that pass was active.
            if super::startup::desktop_stop_requested()?{return Ok(())}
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
            let mut wait = wps_retry_wait(interval, consecutive_errors);
            if !paused {
                if let Some(due) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::next_due_delay(&self.w.state) {
                    wait = wait.min(due.max(Duration::from_millis(250)));
                }
            }
            let wait_started = Instant::now();
            let deadline = wait_started + wait;
            let error_local_cooldown = Duration::from_secs(2);
            let mut next_event_poll = Instant::now() + event_poll;
            let mut next_pin_check = Instant::now() + Duration::from_secs(1);
            let pin_sweep_interval = std::env::var("CLOUDSYNC_PIN_RECONCILE_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&s| s >= 1)
                .map(Duration::from_secs)
                .unwrap_or(Duration::from_secs(300));
            let mut next_pin_sweep = Instant::now() + pin_sweep_interval;
            let mut prev_reject_new_fetch = hydration.refresh(&self.w.state,self.provider.is_some(),|_|Ok(())).map(|o|o.reject_new_fetch).unwrap_or(false);
            while Instant::now() < deadline
                && !super::startup::desktop_stop_requested()?
                && !controls.stop_path().exists()
                && (paused || (!controls.sync_path().exists() && !repair.requested() && !cloudsync_base::storage_transforms::policy_reload_pending(&self.w.state)))
                && !controls.detach_path().exists()
            {
                #[cfg(windows)]
                self.service_checksum_policy_owner(&mut checksum_owner);
                // Explorer "Always keep on this device" / "Free up space" only
                // changes pin state. Keep the O(1) pause/hydration control
                // refresh at 1s, but throttle full-tree pin reconciliation to
                // local change events, reject->allow transitions, or the 5-min
                // safety sweep (never walk 10M files every 1s while idle!).
                if Instant::now() >= next_pin_check {
                    if super::startup::desktop_stop_requested()?{return Ok(())}
                    next_pin_check = Instant::now() + Duration::from_secs(1);
                    let pin_observation=hydration.refresh(&self.w.state,self.provider.is_some(),|reject|match &self.provider{Some(c)=>c.set_pause_hydration_reject(reject),None=>Ok(())})?;
                    if pin_observation.paused != paused { break; }
                    if super::startup::desktop_stop_requested()?{return Ok(())}
                    let unblocked = prev_reject_new_fetch && !pin_observation.reject_new_fetch;
                    prev_reject_new_fetch = pin_observation.reject_new_fetch;
                    if !pin_observation.reject_new_fetch && (unblocked || Instant::now() >= next_pin_sweep) {
                        next_pin_sweep = Instant::now() + pin_sweep_interval;
                        self.reconcile_pin_states();
                    }
                    if !paused && consecutive_errors == 0 && self.pending_audit.should_run(Instant::now()) {
                        if self.audit_pending_sync_root(false).needs_resync {
                            break;
                        }
                    }
                }
                if let Some(cursor) = event_cursor.as_mut() {
                    if Instant::now() >= next_event_poll && matches!(controls.pause_active(), Ok(false)) {
                        if super::startup::desktop_stop_requested()?{return Ok(())}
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
                let local_signaled = local_rx.wait(Duration::from_millis(250));
                if local_signaled && !paused {
                    if consecutive_errors == 0 || wait_started.elapsed() >= error_local_cooldown {
                        local_rx.clear();
                        local_rx.debounce(
                            cloudsync_base::observer::LOCAL_DEBOUNCE,
                            cloudsync_base::observer::LOCAL_DEBOUNCE_MAX,
                            || {
                                super::startup::desktop_stop_requested().unwrap_or(true)
                                    || controls.stop_path().exists()
                                    || controls.detach_path().exists()
                                    || controls.sync_path().exists()
                                    || repair.requested()
                                    || !matches!(controls.pause_active(), Ok(false))
                            },
                        );
                        let scan = observer
                            .as_ref()
                            .map(|obs| obs.take(false))
                            .unwrap_or(cloudsync_base::observer::Scan::Unchanged);
                        if !prev_reject_new_fetch {
                            self.reconcile_pin_states();
                        }
                        if self.has_local_change_for_scan(scan) {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn wps_upload_is_deferred(error:&anyhow::Error)->bool{
    cloudsync_base::upload_source::is_deferred(error.as_ref())||wps365_sdk::client::is_allocation_retry_deferred(error)
}

fn wps_retry_wait(interval: Duration, consecutive_errors: u32) -> Duration {
    let base = interval.min(Duration::from_secs(3600));
    match consecutive_errors {
        0 => base,
        1 => base.min(Duration::from_secs(10)),
        2 => base.min(Duration::from_secs(30)),
        n => {
            let factor = 1u32 << (n - 2).min(4);
            base.saturating_mul(factor).min(Duration::from_secs(3600))
        }
    }
}

/// The cloud has a newer version of a file this client uploaded. Uploads keep
/// no second copy, so replacing the local file would lose the earlier version
/// until it can be set aside as a conflict copy. Concerns this file only.
#[derive(Debug)]
pub(super) struct OwnUploadKept{path:String,refused:Option<u16>}
impl std::fmt::Display for OwnUploadKept{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        write!(f,"{}: the cloud has a newer version of this file, but whether WPS still keeps the version uploaded from this device could not be checked; the local file is kept and the newer version is not downloaded yet",self.path)?;
        // Waiting does not help if the account may not read the history.
        if let Some(status)=self.refused{write!(f," (WPS refuses access to the version history: HTTP {status})")?;}
        Ok(())
    }
}
impl std::error::Error for OwnUploadKept{}

/// Sharing or lock violation, from a file call or from Cloud Filter.
fn is_open_elsewhere(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| match cause.downcast_ref::<std::io::Error>() {
        Some(io) => cfg!(windows) && matches!(io.raw_os_error(), Some(32 | 33)),
        None => { let text = cause.to_string(); text.contains("0x80070020") || text.contains("0x80070021") }
    })
}

fn is_transient_local_race(error: &anyhow::Error) -> bool {
    for cause in error.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::WouldBlock
                || matches!(io.raw_os_error(), Some(32 | 33))
            {
                return true;
            }
        }
        let msg = cause.to_string();
        if msg.contains("file changed while reading")
            || msg.contains("entry changed during scan")
            || msg.contains("local file changed since scan")
            || msg.contains("local path appeared since scan")
            || msg.contains("local file changed while staging")
            || msg.contains("placeholder changed while staging")
            || msg.contains("local path appeared before placeholder creation")
            || msg.contains("local file changed before marking it in sync")
        {
            return true;
        }
    }
    false
}

// Only fixed tokens may cross the UI boundary. The public WPS fault still
// controls severity and whether the user must reconcile, sign in or wait.
fn sync_recovery_category(error: &anyhow::Error) -> &'static str {
    if error.is::<MetadataMismatch>() {
        return "upload-metadata-mismatch";
    }
    if wps365_sdk::client::upload_ticket_fault_diagnostic(error).is_some() {
        return "upload-ticket-rejected";
    }
    if let Some(fault) = error.downcast_ref::<super::startup::Fault>() {
        if fault.code == super::startup::Code::ReconciliationRequired {
            for cause in error.chain() {
                let message = cause.to_string();
                if message.starts_with("Unconfirmed WPS upload") || message.starts_with("WPS sync action UploadNew")
                    || message.starts_with("WPS sync action UpdateFile") {
                    return "upload-commit-pending";
                }
                if message.starts_with("Unconfirmed WPS deletion") {
                    return "delete-confirm-timeout";
                }
            }
        }
    }
    sync_error_category(error)
}

fn sync_error_category(error: &anyhow::Error) -> &'static str {
    if let Some(fault)=error.downcast_ref::<wps365_sdk::client::UploadFault>(){
        return match fault.reason {
            "file-type-denied"=>"upload-type-denied",
            "permission-denied"=>"api-error-403",
            "sign-in"=>"api-error-401",
            "rate-limited"=>"api-error-429",
            "service-unavailable"=>"api-error-5xx",
            _=>match fault.stage {
                "part-ticket"|"part-send"|"block-init"|"merge-ticket"|"merge-send"=>"upload-block-failed",
                "upload-commit"=>"upload-commit-pending",
                _=>"upload-send-failed",
            }
        }
    }
    if is_transient_local_race(error) {
        return "transient-local-race";
    }
    if error.downcast_ref::<super::startup::Fault>().is_some_and(|f| f.code == super::startup::Code::ReconciliationRequired) {
        return "reconciliation-required";
    }
    for cause in error.chain() {
        if let Some(api) = cause.downcast_ref::<wps365_sdk::client::ApiError>() {
            return match api.status {
                401 => "api-error-401",
                403 => "api-error-403",
                404 => "api-error-404",
                409 => "api-error-409",
                429 => "api-error-429",
                500..=599 => "api-error-5xx",
                _ => "api-error",
            };
        }
    }
    if error.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some()) {
        return "network-transport";
    }
    for cause in error.chain() {
        if cause.downcast_ref::<rusqlite::Error>().is_some() {
            return "sqlite-error";
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if cfg!(windows) && matches!(io.raw_os_error(),Some(225|226)) {return "file-protection";}
            if cfg!(windows) && matches!(io.raw_os_error(),Some(32|33)) {return "local-io-sharing-violation";}
            return match io.kind() {
                std::io::ErrorKind::NotFound => "local-io-not-found",
                std::io::ErrorKind::PermissionDenied => "local-io-permission-denied",
                _ => "local-io",
            };
        }
        let msg = cause.to_string();
        if msg.contains("enumerate WPS drive") {
            return "remote-snapshot-failed";
        }
        if msg.contains("scan local WPS workspace") {
            return "local-scan-failed";
        }
        if msg.contains("recursive remote directory deletion is not qualified") {
            return "remote-directory-delete-hold";
        }
        if msg.contains("recursive local directory deletion") || msg.contains("WPS recursive action intersects") {
            return "local-directory-delete-hold";
        }
        if msg.contains("directory conflict relocation") {
            return "directory-conflict-hold";
        }
        if msg.contains("is still listed under parent") {
            return "delete-confirm-timeout";
        }
        if msg.contains("preserve pending revision") || msg.contains("preserve pending") {
            return "upload-commit-pending";
        }
        if msg.contains("sync session account no longer verified") {
            return "session-unverified";
        }
        if msg.contains("renewal") || msg.contains("re-login") {
            return "session-renewal-failed";
        }
        if msg.contains("placeholder") || msg.contains("Cloud Filter") || msg.contains("0x800701") {
            return "cfapi-placeholder-error";
        }
    }
    "sync-action-failed"
}

fn sync_error_safe_detail(error: &anyhow::Error) -> Option<String> {
    if let Some(diag)=error.downcast_ref::<wps365_sdk::client::UploadFault>(){
        return Some(diag.to_string());
    }
    if let Some(mismatch)=error.downcast_ref::<MetadataMismatch>() {
        return Some(format!("WPS sync detail: stage=upload-confirm reason=metadata-mismatch field={}",mismatch.0));
    }
    if let Some(diag) = wps365_sdk::client::upload_ticket_fault_diagnostic(error) {
        return Some(diag);
    }
    for cause in error.chain() {
        let msg = cause.to_string();
        if msg.contains("ordinary held readback scope unavailable") {
            return Some("WPS sync detail: stage=upload-confirm reason=readback-scope-unavailable".into());
        }
        if msg.contains("WPS committed item live listing differs") || msg.contains("WPS committed item missing from live listing")
            || msg.contains("WPS observation ") {
            return Some("WPS sync detail: stage=upload-confirm reason=listing-unconfirmed".into());
        }
        if msg.contains("ordinary committed metadata checksum mismatch") || msg.contains("WPS readback exact content differs")
            || msg.contains("ordinary commit readback bytes differ") {
            return Some("WPS sync detail: stage=upload-confirm reason=checksum-mismatch".into());
        }
        if msg.contains("WPS readback ") || msg.contains("ordinary readback volume reserve") {
            return Some("WPS sync detail: stage=upload-confirm reason=readback-unverified".into());
        }
        if msg.contains("saved-seed explicit commit hint mismatched") {
            return Some("WPS sync detail: stage=upload-confirm reason=receipt-mismatch".into());
        }
        if msg.contains("ordinary committed metadata not exact") {
            return Some("WPS sync detail: stage=upload-confirm reason=metadata-mismatch".into());
        }
        if msg.contains("ordinary upload response not confirmed") {
            return Some("WPS sync detail: stage=upload-confirm reason=listing-unconfirmed".into());
        }
        if msg.contains("ordinary commit result identity unavailable")
            || msg.contains("ordinary upload response identity unavailable")
        {
            return Some("WPS sync detail: stage=upload-confirm reason=commit-identity-absent".into());
        }
        if msg.contains("ordinary update response identity or version not advanced") {
            return Some("WPS sync detail: stage=upload-confirm reason=update-version-not-advanced".into());
        }
        if msg.contains("ordinary alternate upload checksum unavailable") {
            return Some("WPS sync detail: stage=upload-confirm reason=checksum-unavailable".into());
        }
        if msg.contains("WPS remote rename/move unresolved") {
            return Some("WPS sync detail: stage=reconcile reason=pending-rename-move".into());
        }
        if msg.contains("WPS local replacement recovery not enabled") {
            return Some("WPS sync detail: stage=reconcile reason=pending-local-replace".into());
        }
        if msg.contains("WPS pending metadata differs") || msg.contains("WPS commit version differs") {
            return Some("WPS sync detail: stage=reconcile reason=remote-version-mismatch".into());
        }
        if msg.contains("WPS pending source") || msg.contains("WPS pending directory") || msg.contains("WPS pending local") {
            return Some("WPS sync detail: stage=reconcile reason=local-identity-unverified".into());
        }
        if msg.contains("WPS upload response not verified") || msg.contains("pending upload revision") || msg.contains("unconfirmed upload") {
            return Some("WPS sync detail: stage=reconcile reason=pending-upload-revision".into());
        }
        if msg.contains("WPS file version conflict") {
            return Some("WPS sync detail: stage=upload reason=version-conflict".into());
        }
    }
    if error.chain().any(|e| e.to_string().contains("Unconfirmed WPS upload")) {
        return Some("WPS sync detail: stage=reconcile reason=pending-upload-revision".into());
    }
    None
}

#[cfg(test)]
#[test]
fn upload_confirmation_diagnostics_survive_typed_context_without_disclosing_payloads() {
    let mismatch = anyhow::Error::new(MetadataMismatch("version"))
        .context(super::startup::Fault { stage: super::startup::Stage::Synchronization,
            code: super::startup::Code::ReconciliationRequired, metadata_type: None })
        .context("private path and provider content");
    assert_eq!(sync_recovery_category(&mismatch), "upload-metadata-mismatch");
    let pending = super::startup::reconciliation_required("Unconfirmed WPS upload requires reconciliation");
    assert_eq!(sync_recovery_category(&pending), "upload-commit-pending");
    let unrelated = super::startup::reconciliation_required("WPS remote rename/move unresolved");
    assert_eq!(sync_recovery_category(&unrelated), "reconciliation-required");
    assert_eq!(sync_error_safe_detail(&mismatch).as_deref(),
        Some("WPS sync detail: stage=upload-confirm reason=metadata-mismatch field=version"));
    assert_eq!(super::explorer_progress::failure_state(&mismatch), "permanent-error");
    for (message, reason) in [
        ("WPS committed item live listing differs", "listing-unconfirmed"),
        ("ordinary committed metadata checksum mismatch", "checksum-mismatch"),
        ("WPS readback metadata changed", "readback-unverified"),
        ("saved-seed explicit commit hint mismatched", "receipt-mismatch"),
    ] {
        let error = anyhow!("{message} private content").context("private filename");
        assert_eq!(sync_error_safe_detail(&error), Some(format!("WPS sync detail: stage=upload-confirm reason={reason}")));
    }
}

/// Read-only inspection of all pending WPS reconciliation records in `state/wps-sync.db`
/// (unconfirmed `wps_upload_revision`, unresolved `remote_namespace_intent_v1`, and
/// `wps_local_replace_*`). Safe to call while the sync agent is running.
pub fn inspect_pending_reconciliation(_root: &Path, state: &Path) -> Result<serde_json::Value> {
    let db_path = state.join("wps-sync.db");
    if !db_path.try_exists()? {
        return Ok(serde_json::json!({
            "status": "ok",
            "count": 0,
            "has_clearable": false,
            "has_local_replace": false,
            "items": []
        }));
    }
    let mut db = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("open wps-sync.db read-only for pending inspection")?;
    let tx = db.transaction()?;
    let summary = pending_reconciliation_summary(&tx)?;
    tx.commit()?;
    Ok(summary)
}

// The UI reviews a workspace-wide batch. Check it again in the deletion
// transaction, including opaque namespace intent changes at the same path.
fn pending_reconciliation_summary(db: &Connection) -> Result<serde_json::Value> {
    let mut review = blake3::Hasher::new();
    review.update(b"wps-pending-review-v1");
    let table_exists = |name: &str| -> Result<bool> {
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    };
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut has_clearable = false;
    let mut has_local_replace = false;
    if table_exists("wps_upload_revision")? {
        let mut stmt = db.prepare(
            "SELECT id, path, size, expected_id, expected_ver, group_id, parent_id, remote_name,
                    hash, confirmed_id, confirmed_ver FROM wps_upload_revision
             WHERE confirmed_id IS NULL OR confirmed_ver IS NULL ORDER BY path, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, Option<i64>>(9)?,
                r.get::<_, Option<i64>>(10)?,
            ))
        })?;
        for row in rows {
            let record = row?;
            review.update(&serde_json::to_vec(&record)?);
            let (id, path, size, expected_id, ..) = record;
            has_clearable = true;
            items.push(serde_json::json!({
                "kind": "upload-revision",
                "id": id,
                "path": path,
                "size": size,
                "is_update": expected_id > 0
            }));
        }
    }
    if table_exists("wps_meta")? {
        // A commit response may arrive after the user opened the dialog,
        // without any change to the displayed file name or size.
        let mut markers = db.prepare(
            "SELECT key, value FROM wps_meta WHERE key IN ('binding','local_root_v1')
                OR key GLOB 'upload_attempt_v1_*' ORDER BY key",
        )?;
        for marker in markers.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            review.update(&serde_json::to_vec(&marker?)?);
        }
        let raw: Option<String> = db
            .query_row(
                "SELECT value FROM wps_meta WHERE key='remote_namespace_intent_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw_json) = raw {
            review.update(raw_json.as_bytes());
            let display = serde_json::from_str::<serde_json::Value>(&raw_json)
                .ok()
                .and_then(|v| {
                    let old = v.get("old").and_then(serde_json::Value::as_str)?;
                    let new = v.get("new").and_then(serde_json::Value::as_str)?;
                    Some(format!("{old} -> {new}"))
                })
                .unwrap_or_else(|| "remote-namespace-intent".into());
            has_clearable = true;
            items.push(serde_json::json!({
                "kind": "remote-namespace",
                "id": "remote_namespace_intent_v1",
                "path": display,
                "size": 0,
                "is_update": false
            }));
        }
    }
    if table_exists("wps_local_replace_pending_v1")? {
        let mut stmt = db.prepare("SELECT op, path FROM wps_local_replace_pending_v1 ORDER BY path")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (op, path) = row?;
            has_local_replace = true;
            items.push(serde_json::json!({
                "kind": "local-replace",
                "id": op,
                "path": path,
                "size": 0,
                "is_update": false
            }));
        }
    }
    if table_exists("wps_local_replace_receipt_v1")? {
        let mut stmt = db.prepare("SELECT op FROM wps_local_replace_receipt_v1 ORDER BY op")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let op = row?;
            has_local_replace = true;
            items.push(serde_json::json!({
                "kind": "local-replace",
                "id": op,
                "path": format!("receipt:{op}"),
                "size": 0,
                "is_update": false
            }));
        }
    }
    let count = items.len();
    review.update(&serde_json::to_vec(&items)?);
    Ok(serde_json::json!({
        "status": "ok",
        "review_digest": review.finalize().to_hex().to_string(),
        "count": count,
        "has_clearable": has_clearable,
        "has_local_replace": has_local_replace,
        "items": items
    }))
}

/// Explicitly clear stuck unconfirmed `wps_upload_revision` and/or
/// `remote_namespace_intent_v1` rows under the exclusive workspace lock.
/// Never touches confirmed `wps_base` rows, user files, or `wps_local_replace_*`.
pub fn clear_pending_reconciliation(
    root: &Path,
    state: &Path,
    kind: &str,
    confirm_user_decision: bool,
) -> Result<serde_json::Value> {
    clear_reviewed_pending_reconciliation(root, state, kind, confirm_user_decision, None)
}

pub fn clear_reviewed_pending_reconciliation(
    root: &Path,
    state: &Path,
    kind: &str,
    confirm_user_decision: bool,
    review_digest: Option<&str>,
) -> Result<serde_json::Value> {
    ensure!(confirm_user_decision, "explicit --confirm-user-decision is required");
    ensure!(
        matches!(kind, "upload-revision" | "remote-namespace" | "all-unconfirmed"),
        "invalid kind; expected upload-revision, remote-namespace, or all-unconfirmed"
    );
    let ws = Workspace::open(root, state)?;
    let db_path = state.join("wps-sync.db");
    if !db_path.try_exists()? {
        ensure!(review_digest.is_none(), "WPS pending records changed; inspect again");
        return Ok(serde_json::json!({
            "status": "ok",
            "cleared_upload_revisions": 0,
            "cleared_namespace_intents": 0
        }));
    }
    let mut db = Connection::open(&db_path).context("open wps-sync.db to clear pending records")?;
    let table_exists = |conn: &Connection, name: &str| -> Result<bool> {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    };
    let clear_uploads = matches!(kind, "upload-revision" | "all-unconfirmed");
    let clear_ns = matches!(kind, "remote-namespace" | "all-unconfirmed");
    let mut deleted_ids: Vec<String> = Vec::new();
    let mut cleared_paths = Vec::new();
    let mut cleared_upload_revisions = 0usize;
    let mut cleared_namespace_intents = 0usize;
    let tx = db.transaction()?;
    let has_meta = table_exists(&tx, "wps_meta")?;
    if has_meta {
        check_local_root(&tx, &ws.root, ws.root_identity())?;
    }
    if let Some(expected) = review_digest {
        let summary = pending_reconciliation_summary(&tx)?;
        ensure!(summary["review_digest"].as_str() == Some(expected),
            "WPS pending records changed; inspect again");
    }
    if clear_uploads && table_exists(&tx, "wps_upload_revision")? {
        {
            let mut stmt = tx.prepare(
                "SELECT id, path FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, path) = row?;
                if has_meta {
                    // A pre-marker upload can only own feedback recorded on
                    // a later verified visit, keyed by that exact file ID.
                    let key = UploadAttempt::file_key(&tx, &id)?.or_else(|| {
                        let full = ws.path(&path).ok()?;
                        let meta = fs::symlink_metadata(&full).ok()?;
                        (meta.is_file() && !meta.file_type().is_symlink())
                            .then(|| model::file_key(&full, &meta))
                    });
                    if let Some(key) = key.filter(|key| !key.is_empty()) {
                        cleared_paths.push((path, key));
                    }
                }
                deleted_ids.push(id);
            }
        }
        if has_meta {
            for id in &deleted_ids { UploadAttempt::forget(&tx,id)?; }
        }
        cleared_upload_revisions = tx.execute(
            "DELETE FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL",
            [],
        )?;
    }
    if clear_ns && table_exists(&tx, "wps_meta")? {
        cleared_namespace_intents = tx.execute(
            "DELETE FROM wps_meta WHERE key='remote_namespace_intent_v1'",
            [],
        )?;
    }
    tx.commit()?;
    if !deleted_ids.is_empty() {
        #[cfg(windows)]
        if let Ok(Some(mut journal)) = transfer_intent::Journal::open(&ws, &db, false) {
            for id in &deleted_ids {
                let _ = journal.clear_user_confirmed(id)?;
            }
        }
        let archive_dir = state.join("wps-upload-history-v1");
        for id in deleted_ids {
            if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                let _ = fs::remove_file(archive_dir.join(format!("{id}.revision")));
            }
        }
    }
    let explorer = ExplorerPlan::new(&ws.root, std::iter::empty(), true);
    for (rel, key) in &cleared_paths {
        if let Ok(full) = ws.path(rel) {
            let witness = explorer.failure_witness(&full, Some(key));
            super::explorer_progress::resolve_action_feedback(&db, &full, witness.as_ref(), Some(key));
            cloudsync_base::platform::refresh_file(&full);
        }
    }
    Ok(serde_json::json!({
        "status": "ok",
        "cleared_upload_revisions": cleared_upload_revisions,
        "cleared_namespace_intents": cleared_namespace_intents
    }))
}


/// One selected, verified WPS workspace file. This desktop-only path entry
/// uses the same account / folder selection and transform bindings as sync;
/// it never accepts an arbitrary remote object id.
pub struct WpsPathHistory {
    workspace:Workspace,
    client: WpsClient,
    group: i64,
    file: i64,
    relative: String,
    selection: String,
    _profile_lease: fs::File,
}

fn verify_history_local_path(path: &Path, allow_cloud: bool) -> Result<()> {
    verify_wps_path(path,allow_cloud,None)
}



/// Explicit caller-configurable reserve for a historical copy. The percent
/// uses real target-volume total bytes, not remote quota or transfer percent.
/// A free-space observation is not a reservation against concurrent writers.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct HistoryCopyReserve{pub percent:u32,pub minimum_bytes:u64}
impl Default for HistoryCopyReserve{
    fn default()->Self{Self{percent:5,minimum_bytes:0}}
}
impl HistoryCopyReserve{
    fn bytes(self,total:u64)->Result<u64>{
        ensure!(self.percent<=100,"History copy volume reserve percent must be between 0 and 100");
        let proportional=((total as u128*self.percent as u128+99)/100) as u64;
        Ok(self.minimum_bytes.max(proportional))
    }
}
fn history_parent_identity(path:&Path)->Result<String>{
    verify_history_local_path(path,false)?;
    ensure!(path.is_dir()&&path.canonicalize()?==path,"Choose an existing canonical historical-copy parent");
    #[cfg(windows)]{
        cloudsync_base::managed_local_security::local_ntfs(path)?;
        cloudsync_base::managed_local_security::identity(path,true)
    }
    #[cfg(unix)]{
        use std::os::unix::fs::MetadataExt;
        let m=fs::symlink_metadata(path)?;
        ensure!(m.is_dir()&&!m.file_type().is_symlink(),"Historical-copy parent unavailable");
        Ok(format!("{}:{}",m.dev(),m.ino()))
    }
    #[cfg(not(any(windows,unix)))]{anyhow::bail!("Historical-copy target volume identity unsupported")}
}
/// An exact existing local destination parent and a bounded operation budget.
/// This object only validates the user-selected destination; it does not
/// grant remote read access or enumerate other files.
pub struct HistoryCopyTarget{
    output:PathBuf,parent:PathBuf,identity:String,reserve:HistoryCopyReserve,
    min_observed_reserve:u64,budget:wps365_sdk::HistoryDownloadBudget,
}
impl HistoryCopyTarget{
    pub fn prepare(output:&Path,reserve:HistoryCopyReserve)->Result<Self>{
        let absolute=if output.is_absolute(){output.to_owned()}else{
            ensure!(!output.has_root()&&!matches!(output.components().next(),Some(std::path::Component::Prefix(_))),"Choose an unambiguous historical-copy path");
            std::env::current_dir()?.join(output)
        };
        let parent=absolute.parent().context("Choose an existing historical-copy folder")?;
        verify_history_local_path(parent,false)?;
        let parent=parent.canonicalize()?;
        let leaf=absolute.file_name().and_then(|p|p.to_str()).context("Choose a new filename to preserve existing data.")?;
        ensure!(model::valid_path(leaf),"Choose a new filename to preserve existing data.");
        let candidate=parent.join(leaf);
        match fs::symlink_metadata(&candidate){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
            Ok(_)=>anyhow::bail!("Choose a new filename to preserve existing data."),
        }
        let identity=history_parent_identity(&parent)?;
        let total=fs2::total_space(&parent).context("Query historical-copy target volume capacity")?;
        let free=fs2::available_space(&parent).context("Query historical-copy target volume free bytes")?;
        ensure!(total>0&&free<=total,"Historical-copy target volume capacity unavailable");
        let min_observed_reserve=reserve.bytes(total)?;
        ensure!(free>=min_observed_reserve,"Historical-copy target volume lacks its configured reserve");
        let budget=wps365_sdk::HistoryDownloadBudget::from_peak(free-min_observed_reserve);
        let target=Self{output:candidate,parent,identity,reserve,min_observed_reserve,budget};
        target.validate(&target.parent,0)?;
        Ok(target)
    }
    fn validate(&self,parent:&Path,remaining:u64)->Result<()>{
        ensure!(remaining<=self.available_after_reserve(parent)?,"Historical-copy output exceeds the target volume budget");
        Ok(())
    }
    fn available_after_reserve(&self,parent:&Path)->Result<u64>{
        ensure!(parent==self.parent&&history_parent_identity(parent)?==self.identity,"Historical-copy parent identity changed");
        let total=fs2::total_space(parent).context("Recheck historical-copy target volume capacity")?;
        let free=fs2::available_space(parent).context("Recheck historical-copy target volume free bytes")?;
        ensure!(total>0&&free<=total,"Historical-copy target volume capacity unavailable");
        let reserve=self.min_observed_reserve.max(self.reserve.bytes(total)?);
        ensure!(history_parent_identity(parent)?==self.identity,"Historical-copy parent identity changed");
        free.checked_sub(reserve).context("Historical-copy output exceeds the target volume budget")
    }
    pub fn download(&self,client:&WpsClient,group:i64,file:i64,version:i64)->Result<wps365_sdk::WpsHistoryEntry>{
        self.validate(&self.parent,0)?;
        let stage=HistoryPrivateStageOwner::new(self)?;
        client.download_history_to_bounded_owned(group,file,version,&self.output,self.budget,&stage)
    }
    fn download_for_path(&self,client:&WpsClient,group:i64,file:i64,version:i64,relative:&str)->Result<wps365_sdk::WpsHistoryEntry>{
        self.validate(&self.parent,0)?;
        let stage=HistoryPrivateStageOwner::new(self)?;
        client.download_history_to_bounded_owned_for_path(group,file,version,relative,&self.output,self.budget,&stage)
    }
}

/// One owned private child directory on the verified destination volume.
/// No existing directory is reused; no recursive removal or path-only delete
/// is allowed, and unresolved identity retains the private artifact.
struct HistoryPrivateStageOwner<'a>{target:&'a HistoryCopyTarget,path:PathBuf,identity:String}
impl<'a> HistoryPrivateStageOwner<'a>{
    fn new(target:&'a HistoryCopyTarget)->Result<Self>{
        target.validate(&target.parent,0)?;
        let path=target.parent.join(format!("history-private-{}",uuid::Uuid::new_v4().simple()));
        #[cfg(windows)] {
            let qualified=cloudsync_base::managed_local_security::create_private(&path);
            #[cfg(test)] eprintln!("WPS_HISTORY_OWNER_STAGE create-private-qualified={}",qualified.is_ok());
            qualified?;
        }
        #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&path)?;}
        #[cfg(not(any(windows,unix)))] anyhow::bail!("Private historical staging is unavailable");
        let identity=history_parent_identity(&path)?;
        let out=Self{target,path,identity};
        out.verify_directory()?;
        Ok(out)
    }
    fn verify_directory(&self)->Result<()>{
        ensure!(self.path.parent()==Some(self.target.parent.as_path())&&history_parent_identity(&self.path)?==self.identity,
            "Private historical staging directory identity changed");
        #[cfg(windows)] {
            let qualified=cloudsync_base::managed_local_security::private_dir(&self.path);
            #[cfg(test)] eprintln!("WPS_HISTORY_OWNER_STAGE recheck-private-directory={}",qualified.is_ok());
            qualified?;
        }
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            ensure!(fs::symlink_metadata(&self.path)?.mode()&0o077==0,"Historical staging directory not private");
        }
        Ok(())
    }
}
impl Drop for HistoryPrivateStageOwner<'_>{
    fn drop(&mut self){
        if self.verify_directory().is_ok()&&history_parent_identity(&self.target.parent).is_ok_and(|v|v==self.target.identity){
            let _=fs::remove_dir(&self.path);
        }
    }
}
impl wps365_sdk::HistoryPrivateStage for HistoryPrivateStageOwner<'_>{
    fn checkpoint(&self,output:&Path,remaining_peak:u64)->Result<()>{
        ensure!(output==self.target.output,"Historical-copy target changed");
        self.target.validate(&self.target.parent,remaining_peak)?;
        self.verify_directory()
    }
    fn decode_capacity(&self,output:&Path,limit:u64)->Result<u64>{
        ensure!(output==self.target.output,"Historical-copy target changed");
        let available=self.target.available_after_reserve(&self.target.parent)?;
        self.verify_directory()?;
        Ok(limit.min(available))
    }
    fn create(&self)->Result<tempfile::NamedTempFile>{
        self.verify_directory()?;
        let mut builder=tempfile::Builder::new();
        builder.prefix("history-stage-").disable_cleanup(true);
        #[cfg(windows)] let file={
            builder.make_in(&self.path,cloudsync_base::managed_local_security::create_wps_history_child)?
        };
        #[cfg(not(windows))] let file=builder.tempfile_in(&self.path)?;
        self.verify(&file)?;
        Ok(file)
    }
    fn verify(&self,file:&tempfile::NamedTempFile)->Result<()>{
        self.verify_directory()?;
        ensure!(file.path().parent()==Some(self.path.as_path()),"Historical stage outside private directory");
        #[cfg(windows)]{
            use cloudsync_base::managed_local_security as secure;
            let qualified=secure::private_file_locked(file.as_file());
            #[cfg(test)] eprintln!("WPS_HISTORY_OWNER_STAGE created-file-qualified={}",qualified.is_ok());
            qualified?;
            ensure!(secure::locked_id(file.as_file())?==secure::identity(file.path(),false)?,"Historical staging file identity changed");
        }
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            let m=fs::symlink_metadata(file.path())?;let opened=file.as_file().metadata()?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.mode()&0o077==0&&m.nlink()==1&&
                (m.dev(),m.ino())==(opened.dev(),opened.ino()),"Historical staging file identity or permissions changed");
        }
        Ok(())
    }
    fn discard(&self,file:&tempfile::NamedTempFile)->Result<()>{
        self.verify(file)?;
        #[cfg(windows)]{cloudsync_base::managed_local_security::delete_locked(file.as_file())?;}
        #[cfg(unix)]{fs::remove_file(file.path())?;}
        #[cfg(not(any(windows,unix)))] anyhow::bail!("Historical cleanup unavailable");
        Ok(())
    }
    fn publish(&self,file:tempfile::NamedTempFile,output:&Path)->Result<()>{
        self.checkpoint(output,0)?;
        self.verify(&file)?;
        // File was flushed/synced by the SDK. Same-volume no-clobber remains
        // mandatory; a concurrently created target is not an overwrite grant.
        match file.persist_noclobber(output){
            Ok(published)=>{drop(published);Ok(())}
            Err(e)=>{let _=self.discard(&e.file);Err(e.error).context("Save a verified new historical copy without overwriting existing data")}
        }
    }
}

impl WpsPathHistory {
    pub fn open(config: &Config, profile: &str, path: &Path) -> Result<Self> {
        ensure!(config.backend == "wps", "WPS history requires backend 'wps'");
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        let registry = cloudsync_engine::workspaces::Registry::user()?;
        // A registered sync root can have CF_PLACEHOLDER_STATE_SYNC_ROOT
        // without CF_PLACEHOLDER_STATE_PLACEHOLDER. Verify the original
        // spelling too, so resolving an alias never authorizes that alias.
        let registration = registry.select(path);
        let cloud_root = registration.as_ref().ok().map(|s|&s.workspace)
            .filter(|w|w.profile==profile && w.mode=="wps" && w.cloud);
        verify_wps_path(path,cloud_root.is_some(),cloud_root.map(|w|w.root.as_path()))?;
        let registration = registration?;
        ensure!(
            registration.workspace.profile == profile
                && registration.workspace.mode == "wps"
                && !registration.excluded
                && !model::has_reserved_dot_segment(&registration.relative),
            "Select a synchronized WPS file in this workspace"
        );
        // The desktop watcher owns the primary lease and instance locks.
        // Pin retirement without asking that watcher to stop.
        let lease = registry.admit_desktop_auxiliary(profile)?;
        let root = &registration.workspace.root;
        let state = &registration.workspace.state;
        ensure!(root.join(model::WORK).is_dir(), "WPS workspace metadata is unavailable");
        let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_shared_existing(
            profile,root,state,"wps",cloudsync_base::processor_family::ProcessorFamily::CloudSync,config)?;
        let w=route.open_shared_existing(config)?;
        ensure!(
            model::file_key(root, &fs::symlink_metadata(root)?) == registration.workspace.root_id()
                && model::file_key(state, &fs::symlink_metadata(state)?) == registration.workspace.state_id(),
            "workspace or index replaced"
        );
        let selected = w.path(&registration.relative)?;
        ensure!(selected==path.canonicalize()? && fs::symlink_metadata(&selected)?.is_file(),
            "Select a synchronized WPS file in this workspace");
        let history_db=state.join("wps-sync.db"); ensure!(history_db.is_file(),"No synchronized WPS version is available for this file yet");verify_index_path(&history_db,state)?;let db = Connection::open_with_flags(
            &history_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(3))?;
        // Reject an empty/new index before reading any local payload.
        let initialized:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='wps_base')",
            [],|r|r.get(0))?;
        ensure!(initialized,"No synchronized WPS version is available for this file yet");
        let data: String = db.query_row(
            "SELECT data FROM wps_base WHERE path=?1",
            [&registration.relative],
            |r| r.get(0),
        ).optional()?.context("No synchronized WPS version is available for this file yet")?;
        let row: Baseline = serde_json::from_str(&data)?;
        let matches = if cloud::is_placeholder(&selected) && !cloud::is_resident_placeholder(&selected) {
            // Never hydrate an online-only file or accept a generic placeholder.
            registration.workspace.cloud && cloud::owned_root(root)?
            && wps_placeholder_at(&selected,&registration.relative)?.is_some_and(|id|
                id.group_id==row.group_id && id.file_id==row.remote_id && id.fver==row.fver
                && id.size==row.remote_size && id.fsha==row.fsha && id.path==registration.relative)
        } else {
            row.local_matches(&w.inspect(&registration.relative, None, true)?)
        };
        ensure!(
            row.kind == "file" && row.group_id > 0 && row.remote_id > 0 && matches,
            "No synchronized WPS version is available for this file yet"
        );
        // Recheck the exact baseline together with its bindings in a single
        // short WAL snapshot. Never retain a reader during hashing or HTTP.
        let snapshot=db.unchecked_transaction()?;
        let unchanged:bool=snapshot.query_row(
            "SELECT EXISTS(SELECT 1 FROM wps_base WHERE path=?1 AND data=?2)",
            params![&registration.relative,&data],|r|r.get(0))?;
        ensure!(unchanged,"The selected WPS file or version changed; open its history again");
        check_local_root(&snapshot,root,w.root_identity())?;
        let binding: String = snapshot.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        let transform: Option<String> = snapshot.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0)).optional()?;
        snapshot.commit()?;
        drop(db);

        // Authenticate using the existing configured application's normal client,
        // then verify the same non-secret account/scope binding as WpsSync.
        let options = Options::from_config(config)?;
        let client = WpsClient::from_config_with_readonly_session_cache_and_secret_resolver(config,state,|_,_|Ok(None))?;
        let info = client.authenticate_for_bound_sync().context("sign in to WPS")?;
        let spaces = client.list_spaces().context("list WPS spaces")?;
        let mut roots = resolve_roots(config, &options, &spaces, &client)?;
        prepare_active_root_displays(&mut roots)?;
        ensure!(roots.iter().any(|r|r.group_id==row.group_id && is_descendant(&registration.relative,&r.display))
            && scope_binding(&info, &options, &roots)? == binding,
            "WPS sync state belongs to a different account or folder selection; use a new index directory or the original selection");
        let current_transform = client.transform_fingerprint().unwrap_or_else(|| "off".to_owned());
        ensure!(transform.as_deref().unwrap_or("off") == current_transform,
            "WPS transparent transform configuration changed for this workspace; restore the original transform settings or use a new index directory");
        let selected_binding = model::digest(&serde_json::to_vec(&(
            &binding, profile, registration.workspace.root_id(), registration.workspace.state_id(),
            &registration.relative, row.group_id, row.remote_id, &current_transform,
        ))?);
        Ok(Self {workspace:w,client, group:row.group_id, file:row.remote_id, relative:registration.relative,
            selection:selected_binding, _profile_lease:lease})
    }

    pub fn list(&self) -> Result<serde_json::Value> {
        self.workspace.verify()?;
        let histories = self.client.list_histories(self.group, self.file, 0, 50)?;
        ensure!(histories.iter().all(|h| (h.groupid == 0 || h.groupid == self.group)
            && (h.fileid == 0 || h.fileid == self.file)), "WPS history identity mismatch");
        let versions: Vec<_> = histories.into_iter().filter(|h| h.id >= 0 && h.fsize >= 0).map(|h| {
            serde_json::json!({
                "id": h.id.to_string(), "version": h.fver, "size": h.fsize, "size_basis": "stored",
                "time": h.mtime, "current": h.id == 0
            })
        }).collect();
        Ok(serde_json::json!({"selection": self.selection,"versions":versions}))
    }

    pub fn download_copy(&self, expected: &str, version: i64, output: &Path) -> Result<()> {
        self.download_copy_with_reserve(expected,version,output,HistoryCopyReserve::default())
    }
    pub fn download_copy_with_reserve(&self, expected: &str, version: i64, output: &Path, reserve:HistoryCopyReserve) -> Result<()> {
        self.workspace.verify()?;
        ensure!(expected == self.selection && version > 0, "The selected WPS file or version changed; open its history again");
        ensure!(!output.exists(), "Choose a new filename to preserve existing data.");
        let output_parent=output.parent().context("Choose an existing folder outside synchronized workspaces")?;verify_history_local_path(output_parent,false)?;let parent=output_parent.canonicalize()?;
        let name=output.file_name().and_then(|p|p.to_str()).context("Choose a new filename to preserve existing data.")?;ensure!(model::valid_path(name),"Choose a new filename to preserve existing data.");let candidate=parent.join(name);
        for [root,state] in cloudsync_engine::workspaces::Registry::user()?.claimed_folders()? {
            // The download is a distinct local copy, not an implicit new upload
            // or a change to any current synced file or index.
            let folded = |p: &Path| -> PathBuf {
                #[cfg(windows)]
                { PathBuf::from(p.to_string_lossy().to_lowercase()) }
                #[cfg(not(windows))]
                { p.to_path_buf() }
            };
            ensure!(!folded(&candidate).starts_with(folded(&root))
                && !folded(&candidate).starts_with(folded(&state)),
                "Choose an existing folder outside synchronized workspaces");
        }
        HistoryCopyTarget::prepare(&candidate,reserve)?.download_for_path(
            &self.client,self.group,self.file,version,&self.relative)?;
        Ok(())
    }
}


fn require_resolved_journals(db:&Connection)->Result<()> {
    super::local_replace_guard::require_clear(db)?;
    ensure!(!LocalRecycleShield::load(db)?.active(),
        "WPS local recycle recovery pending; keep workspace registration");
    remote_namespace::require_clear(db)?;
    ensure!(remote_delete::Intent::load(db)?.is_none(),
        "WPS remote deletion unresolved; reconcile before detaching or removing workspace");
    Ok(())
}

// Called under the workspace locks, including before the already-plain shortcut.
// Never create an empty database in a workspace that has not started syncing.
#[cfg(windows)]
#[doc(hidden)] pub fn check_removal_journals(state:&Path)->Result<()> {
    verify_index_path(state,state)?;
    ensure!(state.is_dir(),"WPS removal index unavailable");
    let path=state.join("wps-sync.db");
    let mut present=false;
    for leaf in ["wps-sync.db","wps-sync.db-wal","wps-sync.db-shm","wps-sync.db-journal"] {
        let file=state.join(leaf);
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>continue,
            metadata=>{
                ensure!(metadata?.is_file(),"WPS index journal is not a file");
                verify_index_path(&file,state)?;
                if file==path {present=true}
                else {ensure!(present,"WPS index journal without database")}
            }
        }
    }
    if !present{return Ok(())}
    let mut db=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(3))?;
    let tx=db.transaction()?;
    require_resolved_journals(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Restore and unregister a WPS Files-On-Demand root without a running WPS
/// agent. This connects a temporary Cloud Filter provider backed by the
/// configured WPS client to hydrate online-only files, then reverts every
/// placeholder and removes the registration. If the root is already plain the
/// command succeeds; foreign/unregistered reparse points still fail explicitly.
pub fn detach(_root:&Path,_state:&Path,_config:&Config)->Result<()>{
    bail!("WPS detach requires explicit existing registered processor-family owner")
}
pub fn detach_registered(root:&Path,state:&Path,config:&Config,
    route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute)->Result<()>{
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    route.require_existing()?;
    route.require_requested_registered_mode(root,state,"wps",cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    #[cfg(not(windows))]
    {let _=route;bail!("WPS Files On-Demand requires Windows")}
    #[cfg(windows)]
    {
        let (w,verified)=route.open(config)?;
        verified.cloudsync()?;verified.require_config(config)?;
        let transition=verified.begin_configured_detach(&w,config)?;
        detach_held_workspace(&w,config)?;
        if let Some(transition)=transition{transition.commit(&w,&verified,config)?;}
        Ok(())
    }
}
/// Detach a workspace whose actual exclusive owner has already been
/// acquired by the shared family admission route. Never obtain another
/// independent lock pair or treat a missing registration as fresh.
#[cfg(windows)]
pub(crate) fn detach_held_workspace(w:&Workspace,config:&Config)->Result<()>{
    ensure!(config.backend=="wps","WPS detach requires backend 'wps'");
    w.verify()?;
    check_removal_journals(&w.state)?;
    if !cloud::owned_root(&w.root)?{
        cloud::finish_machine_terminal_if_plain(&w.root)?;
        w.verify()?;
        return Ok(())
    }
    let state=w.state.clone();
    let config=config.clone();
    let provider=WpsCloud::start_for_detach(&w.root,move||open_detach_client(&state,&config))
        .context("connect WPS Files On-Demand provider for detach")?;
    detach_with_provider(&w.root,provider)?;
    w.verify()
}
#[cfg(windows)]
fn open_detach_client(state:&Path,config:&Config)->Result<Arc<WpsClient>>{
    let path=state.join("wps-sync.db");
    verify_index_path(&path,state)?;
    let db=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(3))?;
    let binding:String=db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
    drop(db);
    let options=Options::from_config(config)?;
    let client=WpsClient::from_config_checked_with_secret_resolver(
        config,
        state,
        |cred_key,env_name|{
            cloudsync_base::storage_transforms::resolve_storage_secret(
                None,
                &config.backend,
                &config.credentials,
                cred_key,
                env_name,
            )
        },
        |client| verify_detach_account(config,&options,client,&binding),
    )?;
    Ok(Arc::new(client))
}
#[cfg(windows)]
fn verify_detach_account(config:&Config,options:&Options,client:&WpsClient,binding:&str)->Result<()>{
    let info=client.login_info()?;
    let spaces=client.list_spaces()?;
    let roots=resolve_roots(config,options,&spaces,client)?;
    ensure!(info.userid>0 && !roots.is_empty() && scope_binding(&info,options,&roots)?==binding,
        "WPS detach account or selection differs from original index");
    Ok(())
}
#[cfg(windows)]
fn detach_with_provider(root:&Path,mut provider:WpsCloud)->Result<()>{
    let hydrated = cloud::hydrate_tree(root);
    let disconnected = provider.disconnect();
    drop(provider);
    hydrated.context("download online-only WPS files before detaching")?;
    disconnected.context("disconnect WPS Cloud Filter provider")?;
    cloud::revert_tree(root, false).context("restore local WPS files")?;
    cloud::ensure_plain_tree(root)?;
    cloud::unregister(root).context("remove CloudSync sync root registration")?;
    Ok(())
}
#[cfg(windows)]
pub fn finish_retired_wps_keep_local(record:&cloudsync_engine::workspaces::Registration,config:&Config)->Result<()>{
    ensure!(record.is_retired()&&record.cleanup_pending()&&record.cloud&&record.mode=="wps","retired pending WPS required");
    if !cloud::owned_root(&record.root)?{
        // Explicit completion of an already-detached exact root needs no
        // network or guessed account; strictly verify both registrations.
        return cloud::finish_machine_terminal_if_plain(&record.root)
    }
    let client=retire_local_recovery::bound_keep_local_client(record,config)?;
    detach_with_provider(&record.root,WpsCloud::start(&record.root,client)?)
}

/// For active sync only, preserve the established root label/order mapping.
/// Numeric binding does not include display names; never silently remap an
/// existing label to accommodate an otherwise ambiguous final namespace.
fn prepare_active_root_displays(roots:&mut [Root])->Result<()> {
    let mut identities=HashSet::new();
    for root in roots.iter(){
        ensure!(identities.insert((root.group_id,root.folder_id)),"WPS selection contains the same root identity more than once; select distinct roots");
    }
    // Exactly the previous display disambiguation loop and input order.
    let mut used = HashSet::new();
    for root_item in roots.iter_mut() {
        let base = root_item.display.clone();
        let mut suffix = if root_item.folder_id != 0 { root_item.folder_id } else { root_item.group_id };
        while !used.insert(root_item.display.to_lowercase()) {
            root_item.display = format!("{base} ({suffix})");
            suffix = suffix.wrapping_add(1);
        }
    }
    validate_final_root_displays(roots)
}
fn validate_final_root_displays(roots:&[Root])->Result<()> {
    let mut exact=HashSet::new();
    for root in roots{
        ensure!(exact.insert(root.display.as_str()),"WPS selected roots share a final local display path; select distinct roots");
    }
    #[cfg(windows)]{
        use std::cmp::Ordering;
        use windows_sys::Win32::Globalization::{CompareStringOrdinal,CSTR_EQUAL,CSTR_GREATER_THAN,CSTR_LESS_THAN};
        let mut labels=roots.iter().map(|r|r.display.encode_utf16().collect::<Vec<_>>()).collect::<Vec<_>>();
        // Current sanitized labels are bounded and nonempty. Do not ask a
        // locale or a guessed Unicode normalization to determine equality.
        ensure!(labels.iter().all(|s|!s.is_empty()&&s.len()<=i32::MAX as usize),"WPS final root label unavailable");
        let compare=|a:&[u16],b:&[u16]|unsafe{CompareStringOrdinal(a.as_ptr(),a.len() as i32,b.as_ptr(),b.len() as i32,1)};
        let mut unavailable=false;
        labels.sort_unstable_by(|a,b|match compare(a,b){
            CSTR_LESS_THAN=>Ordering::Less,CSTR_GREATER_THAN=>Ordering::Greater,CSTR_EQUAL=>Ordering::Equal,
            _=>{unavailable=true;a.cmp(b)},
        });
        ensure!(!unavailable,"WPS Windows root label comparison unavailable");
        for pair in labels.windows(2){
            // Conservatively refuse OS ordinal case-equivalence, even on a
            // case-sensitive directory. No claim of volume-specific alias proof.
            ensure!(compare(&pair[0],&pair[1])==CSTR_LESS_THAN,"WPS selected roots share an ambiguous Windows local display path; select distinct roots");
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn active_root_display_mapping_preserves_existing_suffixes_and_refuses_ambiguous_final_labels()->Result<()> {
    let root=|name:&str,group_id:i64,folder_id:i64|Root{display:safe_segment(name,folder_id),group_id,folder_id};
    let mut roots=vec![root("Docs",1,2),root("docs",1,3),root("docs (3)",1,4),root("A?",2,5),root("A*",2,6),root("羊",3,7),root("青",3,8)];
    let identities=roots.iter().map(|r|(r.group_id,r.folder_id)).collect::<Vec<_>>();
    prepare_active_root_displays(&mut roots)?;
    assert_eq!(roots.iter().map(|r|r.display.as_str()).collect::<Vec<_>>(),vec!["Docs","docs (3)","docs (3) (4)","A_","A_ (6)","羊","青"]);
    assert_eq!(roots.iter().map(|r|(r.group_id,r.folder_id)).collect::<Vec<_>>(),identities);
    let mut repeated=vec![root("first",1,2),root("second",1,2)];
    assert!(prepare_active_root_displays(&mut repeated).is_err());
    assert!(validate_final_root_displays(&[root("same",1,2),root("same",1,3)]).is_err());
    #[cfg(windows)]
    assert!(validate_final_root_displays(&[root("Case",1,2),root("case",1,3)]).is_err());
    assert!(validate_final_root_displays(&[root("Case",1,2),root("Case2",1,3)]).is_ok());
    Ok(())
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

// A rename is namespace evidence, not content evidence. Refresh the remote
// version stamp only when the existing positive version snapshot is unchanged
// or the same stored byte size and valid provider SHA-1 prove equal content.
// A moved ordinary file otherwise keeps its prior content witness for the
// normal three-way planner to see the changed remote version.
// Read-only complete local tree observation. This helper does NOT authorize
// deletion or relocation; the caller holds those recursive actions until a
// same-handle, ancestor-pinned operation is available.
fn verify_wps_selected_local_tree(root:&Path,dest:&Path,path:&str,local:&BTreeMap<String,Entry>,
    selected:impl Fn(&str)->bool,inspect:impl Fn(&str)->Result<Entry>)->Result<()>{
 ensure!(model::valid_path(path)&&selected(path)&&!model::has_reserved_dot_segment(path),"WPS recursive target is outside selection");
 for entry in walkdir::WalkDir::new(dest).follow_links(false){
    let entry=entry?;
    let name=entry.path().strip_prefix(root)?.to_str().context("non-UTF8 WPS tree path")?.replace('\\',"/");
    ensure!(model::valid_path(&name)&&(name==path||is_descendant(&name,path))&&selected(&name)&&!model::has_reserved_dot_segment(&name),
        "WPS recursive action intersects excluded, hidden or unmapped local entry; folder retained");
    let metadata=fs::symlink_metadata(entry.path())?;
    ensure!((metadata.is_file()||metadata.is_dir())&&!metadata.file_type().is_symlink(),
        "WPS recursive action intersects nonordinary local entry; folder retained");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(metadata.file_attributes()&(0x400|0x2)==0,"WPS recursive action intersects reparse or hidden entry; folder retained");
    }
    let current=inspect(&name)?;
    let expected=local.get(&name).context("WPS recursive action intersects unobserved local entry; folder retained")?;
    ensure!(!expected.file_key.is_empty()&&current.file_key==expected.file_key&&current.same(expected),
        "WPS recursive action local physical observation changed; folder retained");
 }
 for (name,expected) in local.iter(){
    if name==path||is_descendant(name,path){
        ensure!(selected(name)&&!model::has_reserved_dot_segment(name),"WPS recursive action intersects excluded local baseline; folder retained");
        let current=inspect(name)?;
        ensure!(!expected.file_key.is_empty()&&current.file_key==expected.file_key&&current.same(expected),
            "WPS recursive action local physical observation changed; folder retained");
    }
 }
 Ok(())
}

#[cfg(test)]
mod wps_recursive_exclusion_safety_tests{
 use super::*;
 #[test]
 fn physical_tree_refuses_excluded_hidden_unknown_and_replaced_entries(){
    let temp=tempfile::tempdir().unwrap();
    let root=temp.path();
    let fixture=|dir:&str,leaves:&[&str]|{
        let dest=root.join(dir);
        fs::create_dir(&dest).unwrap();
        let mut entries=BTreeMap::new();
        entries.insert(dir.to_owned(),Entry{kind:"dir".into(),file_key:format!("fake-{dir}"),..Entry::default()});
        for leaf in leaves{
            let name=format!("{dir}/{leaf}");
            fs::write(root.join(&name),b"own synthetic bytes").unwrap();
            entries.insert(name.clone(),Entry{kind:"file".into(),file_key:format!("fake-{name}"),
                hash:model::digest(b"own synthetic bytes"),size:19,..Entry::default()});
        }
        (dest,entries)
    };
    let (clean,clean_entries)=fixture("clean",&["visible"]);
    let inspect=|name:&str|clean_entries.get(name).cloned().context("missing synthetic scan row");
    assert!(verify_wps_selected_local_tree(root,&clean,"clean",&clean_entries,|_|true,inspect).is_ok());
    let replaced=|name:&str|->Result<Entry>{let mut e=inspect(name)?;if name=="clean/visible"{e.file_key="fake-replacement".into();}Ok(e)};
    assert!(verify_wps_selected_local_tree(root,&clean,"clean",&clean_entries,|_|true,replaced).is_err());
    let (excluded,excluded_entries)=fixture("excluded-tree",&["visible","excluded"]);
    assert!(verify_wps_selected_local_tree(root,&excluded,"excluded-tree",&excluded_entries,|n|n!="excluded-tree/excluded",
        |n|excluded_entries.get(n).cloned().context("missing synthetic row")).is_err());
    let (hidden,hidden_entries)=fixture("hidden-tree",&["visible",".cloudsync-tmp"]);
    assert!(verify_wps_selected_local_tree(root,&hidden,"hidden-tree",&hidden_entries,|_|true,
        |n|hidden_entries.get(n).cloned().context("missing synthetic row")).is_err());
    let (unknown,mut unknown_entries)=fixture("unknown-tree",&["visible","new"]);
    unknown_entries.remove("unknown-tree/new");
    assert!(verify_wps_selected_local_tree(root,&unknown,"unknown-tree",&unknown_entries,|_|true,
        |n|unknown_entries.get(n).cloned().context("missing synthetic row")).is_err());
    fs::write(root.join("sibling"),b"own sibling").unwrap();
    assert_eq!(fs::read(excluded.join("excluded")).unwrap(),b"own synthetic bytes");
    assert_eq!(fs::read(hidden.join(".cloudsync-tmp")).unwrap(),b"own synthetic bytes");
    assert_eq!(fs::read(unknown.join("new")).unwrap(),b"own synthetic bytes");
    assert_eq!(fs::read(clean.join("visible")).unwrap(),b"own synthetic bytes");
    assert_eq!(fs::read(root.join("sibling")).unwrap(),b"own sibling");
 }
}

fn require_namespace_completion(metadata:&WpsFile,listed:&WpsFile)->Result<()> {
    ensure!(listed.id>0&&listed.groupid>0&&listed.parentid>=0&&listed.fver>0&&
        listed.ftype=="file"&&!listed.deleted&&!listed.fname.is_empty()&&listed.fsize>=0,
        "WPS namespace live listing identity invalid");
    ensure!(metadata.id==listed.id&&metadata.groupid==listed.groupid&&metadata.parentid==listed.parentid&&
        metadata.fname==listed.fname&&metadata.fver==listed.fver&&!metadata.deleted&&
        (metadata.ftype.is_empty()||metadata.ftype=="file")&&metadata.fsize==listed.fsize&&
        (metadata.mtime==0||metadata.mtime==listed.mtime)&&
        (metadata.fsha.is_empty()||metadata.fsha.eq_ignore_ascii_case(&listed.fsha)),
        "WPS namespace metadata and exact live listing differ");
    Ok(())
}
#[cfg(test)]
#[test]
fn namespace_completion_requires_live_exact_listing(){
    let file=WpsFile{id:1,groupid:2,parentid:0,fname:"item".into(),fver:3,ftype:"file".into(),fsize:9,mtime:8,fsha:"abc".into(),..WpsFile::default()};
    require_namespace_completion(&file,&file).unwrap();
    let mut wrong=file.clone();wrong.deleted=true;assert!(require_namespace_completion(&file,&wrong).is_err());
    let mut wrong=file.clone();wrong.parentid=1;assert!(require_namespace_completion(&file,&wrong).is_err());
    let mut wrong=file.clone();wrong.id=9;assert!(require_namespace_completion(&file,&wrong).is_err());
    let mut wrong=file.clone();wrong.fver=4;assert!(require_namespace_completion(&file,&wrong).is_err());
    let mut wrong=file.clone();wrong.ftype="folder".into();assert!(require_namespace_completion(&file,&wrong).is_err());
    let mut wrong=file.clone();wrong.fsha="different".into();assert!(require_namespace_completion(&file,&wrong).is_err());
}

fn rename_content_unchanged(base:&Baseline,node:&RemoteNode)->bool{
 let valid_sha1=|s:&str|s.len()==40&&s.bytes().all(|c|c.is_ascii_hexdigit());
 base.kind=="file"&&node.kind=="file"&&base.remote_id>0&&base.remote_id==node.id&&
 node.group_id>0&&base.group_id>0&&base.fver>0&&node.fver>0&&
 (matches_base_remote(base,node)||(base.remote_size==node.size&&valid_sha1(&base.fsha)&&
  valid_sha1(&node.fsha)&&base.fsha.eq_ignore_ascii_case(&node.fsha)))
}
fn rebind_rename_baseline(base:&Baseline,node:&RemoteNode,entry:&Entry)->Result<(Baseline,bool)>{
 let same_content=rename_content_unchanged(base,node);
 let mut next=base.clone();
 next.group_id=node.group_id;
 next.remote_id=node.id;
 next.parent_id=node.parent_id;
 next.remote_name=node.remote_name.clone();
 next.local_mtime=entry.modified;
 next.local_file_key=entry.file_key.clone();
 if same_content{
  next.remote_mtime=node.mtime;
  next.remote_size=node.size;
  next.fver=node.fver;
  next.fsha=node.fsha.clone();
 }
 // Namespace rebinding itself must not turn unproved content into an
 // apparently matching remote stamp (e.g. same stamps after a group move).
 ensure!(same_content||!matches_base_remote(&next,node),"WPS rename content remains unproved and would appear unchanged; baseline retained");
 Ok((next,same_content))
}

/// A restore of a deleted remote subtree is not authority to replace a newly
/// observed file. Keep the existing unchanged/download case; only an exact
/// prior remote witness permits an explicit update of a surviving file.
fn restore_remote_file_action(path:&str,local:&Entry,base:Option<&Baseline>,remote:Option<&RemoteNode>)->Action{
    let Some(node)=remote else{return Action::UploadNew{path:path.to_owned()}};
    if let Some(base)=base{
        if qualified_planned_update(path,node)&&base.kind=="file"&&base.parent_id==node.parent_id
            &&base.remote_name==node.remote_name&&matches_base_remote(base,node){
            return if base.local_matches(local){Action::DownloadFile{path:path.to_owned()}}
                else{Action::UpdateFile{path:path.to_owned()}};
        }
    }
    Action::Conflict{path:path.to_owned()}
}
fn qualified_planned_update(path:&str,node:&RemoteNode)->bool{
    node.path==path&&node.kind=="file"&&!node.is_root&&node.group_id>0&&node.id>0
        &&node.fver>0&&node.parent_id>=0&&!node.remote_name.is_empty()
}
/// Validate only the already planned snapshot. This is neither a fresh server
/// observation nor a conditional provider update; there is no atomic CAS claim.
fn planned_upload_target<'a>(path:&str,is_update:bool,remote:Option<&'a RemoteNode>)->Result<Option<&'a RemoteNode>>{
    match (is_update,remote){
        (false,None)=>Ok(None),
        (true,Some(node)) if qualified_planned_update(path,node)=>Ok(Some(node)),
        _=>bail!("WPS upload plan target changed or is unqualified; refusing implicit replacement or recreation"),
    }
}

#[cfg(test)]
mod restore_remote_upload_classification_tests{
    use super::*;
    #[test]
    fn restore_surviving_file_requires_exact_prior_remote_witness(){
        let path="root/file";
        let local=Entry{kind:"file".into(),hash:"local".into(),size:5,..Entry::default()};
        let mut node=RemoteNode{path:path.into(),group_id:1,id:2,parent_id:3,kind:"file".into(),
            remote_name:"file".into(),size:5,mtime:7,fver:8,fsha:"sha".into(),is_root:false};
        let base=Baseline::from_parts(&local,&node.as_file(),node.parent_id);
        assert!(matches!(restore_remote_file_action(path,&local,Some(&base),None),Action::UploadNew{..}));
        assert!(matches!(restore_remote_file_action(path,&local,Some(&base),Some(&node)),Action::DownloadFile{..}));
        let mut edited=local.clone();edited.hash="edited".into();
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::UpdateFile{..}));
        assert!(matches!(restore_remote_file_action(path,&edited,None,Some(&node)),Action::Conflict{..}));
        node.id=9;
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::Conflict{..}));
        node.id=2;node.fver=10;
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::Conflict{..}));
        node.fver=8;node.parent_id=11;
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::Conflict{..}));
        node.parent_id=3;node.remote_name="other".into();
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::Conflict{..}));
        node.remote_name="file".into();node.kind="dir".into();
        assert!(matches!(restore_remote_file_action(path,&edited,Some(&base),Some(&node)),Action::Conflict{..}));
        assert!(matches!(restore_remote_file_action("root/sibling",&edited,None,None),Action::UploadNew{..}));
    }
    #[test]
    fn upload_executor_does_not_convert_create_or_update_to_the_other(){
        let path="root/file";
        let mut node=RemoteNode{path:path.into(),group_id:1,id:2,parent_id:3,kind:"file".into(),
            remote_name:"file".into(),size:5,mtime:7,fver:8,fsha:"sha".into(),is_root:false};
        assert!(planned_upload_target(path,false,None).unwrap().is_none());
        assert!(planned_upload_target(path,true,Some(&node)).unwrap().is_some());
        assert!(planned_upload_target(path,false,Some(&node)).is_err());
        assert!(planned_upload_target(path,true,None).is_err());
        assert!(planned_upload_target("root/other",true,Some(&node)).is_err());
        node.fver=0;assert!(planned_upload_target(path,true,Some(&node)).is_err());
        node.fver=8;node.kind="dir".into();
        assert!(planned_upload_target(path,true,Some(&node)).is_err());
        assert!(planned_upload_target(path,false,Some(&node)).is_err());
    }
}

// Recheck the selected snapshot at dispatch. This cannot protect against a
// provider-side change after enumeration without a conditional delete API.
fn verify_remote_delete(enabled: bool, base: &Baseline, node: &RemoteNode) -> Result<()> {
    ensure!(enabled, "WPS remote deletion is disabled; item retained");
    ensure!(
        !node.is_root && node.kind == "file" && node.group_id > 0 && node.id > 0
            && node.fver > 0 && node.parent_id == base.parent_id
            && node.remote_name == base.remote_name && matches_base_remote(base, node),
        "WPS planned delete snapshot target or version differs"
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn remote_delete_requires_enabled_policy_and_exact_snapshot() {
    let file = WpsFile {
        id: 51, groupid: 1, parentid: 11, fname: "item".into(), ftype: "file".into(),
        fsize: 7, fver: 2, mtime: 12, fsha: "a".repeat(40), ..WpsFile::default()
    };
    let local = Entry { kind: "file".into(), size: 7, ..Entry::default() };
    let mut base = Baseline::from_parts(&local, &file, 11);
    let mut node = RemoteNode::from_file("root/item".into(), &file, 11, false);
    verify_remote_delete(true, &base, &node).unwrap();
    assert!(verify_remote_delete(false, &base, &node).is_err());
    node.id += 1;
    assert!(verify_remote_delete(true, &base, &node).is_err());
    node.id = file.id;
    node.fver += 1;
    assert!(verify_remote_delete(true, &base, &node).is_err());
    base.fver = 0;
    node.fver = 0;
    assert!(verify_remote_delete(true, &base, &node).is_err());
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

fn exact_baseline_raw(db:&Connection,path:&str)->Result<Option<String>> {
    Ok(db.query_row("SELECT data FROM wps_base WHERE path COLLATE BINARY=?1",[path],|r|r.get(0)).optional()?)
}

/// Preserve exact prior rename evidence without assuming the filesystem move
/// and SQLite are a single transaction. A distinct destination witness blocks
/// admission, and a changed raw prior blocks settlement rather than replay.
fn observe_remote_rename_baseline(db:&Connection,baseline:&BTreeMap<String,Baseline>,old:&str,new:&str,expected:&Baseline)->Result<String> {
    ensure!(old!=new&&baseline.get(old)==Some(expected)&&!baseline.contains_key(new),"WPS remote rename baseline path collision or prior changed; retained");
    let raw=exact_baseline_raw(db,old)?.context("WPS remote rename prior baseline unavailable")?;
    ensure!(serde_json::from_str::<Baseline>(&raw)?==*expected&&exact_baseline_raw(db,new)?.is_none(),"WPS remote rename baseline destination occupied or prior changed; retained");
    Ok(raw)
}
#[cfg(any(test,not(feature="owned-wps-loopback-fixture")))]
fn settle_remote_rename_baseline(db:&mut Connection,baseline:&mut BTreeMap<String,Baseline>,old:&str,new:&str,old_raw:&str,value:Baseline)->Result<()> {
    #[cfg(feature="owned-wps-loopback-fixture")]
    {settle_remote_rename_baseline_inner(db,baseline,old,new,old_raw,value,false)}
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    {settle_remote_rename_baseline_inner(db,baseline,old,new,old_raw,value)}
}
fn settle_remote_rename_baseline_inner(db:&mut Connection,baseline:&mut BTreeMap<String,Baseline>,old:&str,new:&str,old_raw:&str,value:Baseline,
    #[cfg(feature="owned-wps-loopback-fixture")] fail_before_commit:bool)->Result<()> {
    let expected=serde_json::from_str::<Baseline>(old_raw)?;
    ensure!(old!=new&&baseline.get(old)==Some(&expected)&&!baseline.contains_key(new),"WPS remote rename memory witness changed; retained");
    let data=serde_json::to_string(&value)?;
    let tx=db.transaction()?;
    ensure!(exact_baseline_raw(&tx,new)?.is_none(),"WPS remote rename destination witness appeared; retained");
    ensure!(tx.execute("DELETE FROM wps_base WHERE path COLLATE BINARY=?1 AND data COLLATE BINARY=?2",params![old,old_raw])?==1,
        "WPS remote rename raw prior changed; retained");
    tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)",params![new,data])?;
    // Explicit owned-loopback fault after both SQL writes, without adding a
    // forbidden trigger or weakening the normal recycle/schema guards.
    #[cfg(feature="owned-wps-loopback-fixture")]
    ensure!(!fail_before_commit,"fixture remote local rename settlement interrupted");
    tx.commit()?;
    baseline.remove(old);
    baseline.insert(new.to_owned(),value);
    Ok(())
}

#[cfg(test)]
#[test]
fn remote_rename_baseline_keeps_exact_prior_and_independent_destination_on_failure()->Result<()> {
    let mut db=Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;")?;
    let old="root/old";let new="root/new";let sibling="root/other";
    let mut prior=Baseline::dir(1,2,1,"old",10,3);prior.kind="file".into();
    let mut next=prior.clone();next.remote_name="new".into();
    let independent=Baseline::dir(1,7,1,"other",10,1);
    let prior_raw=format!(" {} ",serde_json::to_string(&prior)?);
    let independent_raw=serde_json::to_string(&independent)?;
    let mut baseline=BTreeMap::from([(old.to_owned(),prior.clone()),(sibling.to_owned(),independent.clone())]);
    db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![old,prior_raw])?;
    db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![sibling,independent_raw])?;
    let before=baseline.clone();
    let raw=observe_remote_rename_baseline(&db,&baseline,old,new,&prior)?;
    assert_eq!(raw,prior_raw);
    db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![new,independent_raw])?;
    assert!(observe_remote_rename_baseline(&db,&baseline,old,new,&prior).is_err());
    assert!(settle_remote_rename_baseline(&mut db,&mut baseline,old,new,&raw,next.clone()).is_err());
    assert_eq!(exact_baseline_raw(&db,new)?.as_deref(),Some(independent_raw.as_str()));
    assert_eq!(exact_baseline_raw(&db,old)?.as_deref(),Some(raw.as_str()));
    assert_eq!(baseline,before);
    db.execute("DELETE FROM wps_base WHERE path=?1",[new])?;
    let changed_raw=serde_json::to_string(&prior)?;
    db.execute("UPDATE wps_base SET data=?2 WHERE path=?1",params![old,changed_raw])?;
    assert!(settle_remote_rename_baseline(&mut db,&mut baseline,old,new,&raw,next.clone()).is_err());
    assert_eq!(exact_baseline_raw(&db,old)?.as_deref(),Some(changed_raw.as_str()));
    assert_eq!(baseline,before);
    db.execute("UPDATE wps_base SET data=?2 WHERE path=?1",params![old,raw])?;
    db.execute_batch("CREATE TRIGGER refuse_rename BEFORE INSERT ON wps_base WHEN NEW.path='root/new' BEGIN SELECT RAISE(ABORT,'synthetic insert refusal'); END;")?;
    assert!(settle_remote_rename_baseline(&mut db,&mut baseline,old,new,&raw,next.clone()).is_err());
    assert_eq!(exact_baseline_raw(&db,old)?.as_deref(),Some(raw.as_str()));
    assert!(exact_baseline_raw(&db,new)?.is_none());assert_eq!(baseline,before);
    db.execute_batch("DROP TRIGGER refuse_rename;")?;
    settle_remote_rename_baseline(&mut db,&mut baseline,old,new,&raw,next.clone())?;
    assert!(exact_baseline_raw(&db,old)?.is_none());assert!(!baseline.contains_key(old));
    assert_eq!(serde_json::from_str::<Baseline>(&exact_baseline_raw(&db,new)?.unwrap())?,next);
    assert_eq!(baseline.get(new),Some(&next));assert_eq!(baseline.get(sibling),Some(&independent));
    assert_eq!(exact_baseline_raw(&db,sibling)?.as_deref(),Some(independent_raw.as_str()));
    Ok(())
}

/// Exact raw tree snapshot for a fully resolved canonical file conflict.
/// Reject unexpected database-only or changed memory witnesses before moving
/// local bytes; compare the raw snapshot again inside the SQL transaction.
fn observe_conflict_baseline_tree(db:&Connection,baseline:&BTreeMap<String,Baseline>,path:&str)->Result<BTreeMap<String,String>> {
    let prefix=format!("{path}/");
    let encoding:String=db.query_row("PRAGMA encoding",[],|r|r.get(0))?;
    let (sql,end,range)=match encoding.as_str(){
        "UTF-8"=>("SELECT path,data FROM wps_base WHERE path COLLATE BINARY=?1 OR (path COLLATE BINARY>=?2 AND path COLLATE BINARY<?3)",format!("{path}0"),true),
        "UTF-16le"|"UTF-16be"=>("SELECT path,data FROM wps_base WHERE path COLLATE BINARY=?1 OR substr(CAST(path AS BLOB),1,length(CAST(?2 AS BLOB)))=CAST(?2 AS BLOB)",String::new(),false),
        _=>bail!("WPS baseline database encoding unavailable"),
    };
    let mut stmt=db.prepare(sql)?;
    let mut rows=if range{stmt.query(params![path,prefix,end])?}else{stmt.query(params![path,prefix])?};
    let mut observed=BTreeMap::new();
    while let Some(row)=rows.next()?{
        let key:String=row.get(0)?;let raw:String=row.get(1)?;
        ensure!(key==path||is_descendant(&key,path),"WPS conflict baseline outside exact tree");
        let known=baseline.get(&key).context("WPS conflict has independent database baseline; retained")?;
        ensure!(serde_json::from_str::<Baseline>(&raw)?==*known,"WPS conflict baseline changed; retained");
        ensure!(observed.insert(key,raw).is_none(),"WPS conflict baseline duplicate; retained");
    }
    ensure!(baseline.keys().filter(|k|k.as_str()==path||is_descendant(k,path)).all(|k|observed.contains_key(k)),"WPS conflict baseline missing; retained");
    Ok(observed)
}
fn settle_resolved_conflict_baseline(db:&mut Connection,baseline:&mut BTreeMap<String,Baseline>,path:&str,prior:&BTreeMap<String,String>,value:Baseline)->Result<()> {
    let data=serde_json::to_string(&value)?;
    let tx=db.transaction()?;
    ensure!(observe_conflict_baseline_tree(&tx,baseline,path)?==*prior,"WPS canonical conflict prior raw baseline changed; retained");
    delete_baseline_tree_exact(&tx,path)?;
    tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)",params![path,data])?;
    tx.commit()?;
    remove_baseline_subtree(baseline, path);
    baseline.insert(path.to_owned(),value);
    Ok(())
}

#[cfg(test)]
#[test]
fn planner_path_skipped_and_subtree_range_boundaries_are_exact()->Result<()> {
    let skip: BTreeSet<String> = ["a/b", "dir", "x/y/z"].into_iter().map(str::to_owned).collect();
    for (path, expected) in [
        ("a", false),
        ("a/b", true),
        ("a/b/c", true),
        ("a/b/c/d", true),
        ("a/bc", false),
        ("a/b-2/c", false),
        ("dir", true),
        ("dir/file.txt", true),
        ("dir2/file.txt", false),
        ("dir-other/file.txt", false),
        ("x/y/z", true),
        ("x/y/z/leaf", true),
        ("x/y/zz/leaf", false),
    ] {
        assert_eq!(planner_path_skipped(&skip, path), expected, "mismatch for {path}");
        let linear = skip.iter().any(|prefix| path == prefix || is_descendant(path, prefix));
        assert_eq!(planner_path_skipped(&skip, path), linear, "parity mismatch for {path}");
    }
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE wps_upload_revision(
            path TEXT PRIMARY KEY,
            group_id INTEGER NOT NULL,
            parent_id INTEGER NOT NULL,
            remote_name TEXT NOT NULL,
            expected_id INTEGER NOT NULL,
            confirmed_id INTEGER,
            confirmed_ver INTEGER
        );",
    )?;
    assert!(!has_pending_upload_revisions(&db)?);
    db.execute(
        "INSERT INTO wps_upload_revision VALUES('dir2/item.txt', 1, 10, 'item.txt', 20, NULL, NULL)",
        [],
    )?;
    assert!(has_pending_upload_revisions(&db)?);
    let mut remote = BTreeMap::new();
    remote.insert(
        "dir/child.txt".to_owned(),
        RemoteNode {
            path: "dir/child.txt".into(),
            kind: "file".into(),
            group_id: 1,
            id: 21,
            parent_id: 11,
            remote_name: "child.txt".into(),
            fver: 1,
            size: 10,
            mtime: 1,
            fsha: "a".repeat(40),
            is_root: false,
        },
    );
    remote.insert(
        "dir2/item.txt".to_owned(),
        RemoteNode {
            path: "dir2/item.txt".into(),
            kind: "file".into(),
            group_id: 1,
            id: 20,
            parent_id: 10,
            remote_name: "item.txt".into(),
            fver: 1,
            size: 10,
            mtime: 1,
            fsha: "b".repeat(40),
            is_root: false,
        },
    );
    assert!(!pending_upload_subtree_intersects(&db, "dir", &remote, Some((1, 11)))?);
    assert!(pending_upload_subtree_intersects(&db, "dir2", &remote, Some((1, 10)))?);
    Ok(())
}

#[cfg(test)]
#[test]
fn resolved_conflict_baseline_preserves_raw_tree_and_independent_alias_on_failure()->Result<()> {
    let mut db=Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;")?;
    let path="root/Target";let child="root/Target/child";let alias="root/target/unknown";
    let mut baseline=BTreeMap::new();
    for (id,p) in [(2,path),(3,child),(4,alias)]{
        let base=Baseline::dir(1,id,1,p,10,1);
        let raw=format!(" {} ",serde_json::to_string(&base)?);
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![p,raw])?;
        baseline.insert(p.to_owned(),base);
    }
    let original=baseline.clone();let prior=observe_conflict_baseline_tree(&db,&baseline,path)?;
    assert_eq!(prior.len(),2);let alias_raw=exact_baseline_raw(&db,alias)?;
    let next=Baseline::dir(1,2,1,"Target",11,2);
    let changed_raw=serde_json::to_string(&baseline[child])?;
    db.execute("UPDATE wps_base SET data=?2 WHERE path=?1",params![child,changed_raw])?;
    assert!(settle_resolved_conflict_baseline(&mut db,&mut baseline,path,&prior,next.clone()).is_err());
    assert_eq!(baseline,original);assert_eq!(exact_baseline_raw(&db,child)?.as_deref(),Some(changed_raw.as_str()));
    db.execute("UPDATE wps_base SET data=?2 WHERE path=?1",params![child,&prior[child]])?;
    db.execute("INSERT INTO wps_base VALUES(?1,?2)",params!["root/Target/new",&prior[child]])?;
    assert!(settle_resolved_conflict_baseline(&mut db,&mut baseline,path,&prior,next.clone()).is_err());
    assert_eq!(baseline,original);assert!(exact_baseline_raw(&db,"root/Target/new")?.is_some());
    db.execute("DELETE FROM wps_base WHERE path=?1",["root/Target/new"])?;
    db.execute_batch("CREATE TRIGGER refuse_conflict BEFORE INSERT ON wps_base WHEN NEW.path='root/Target' BEGIN SELECT RAISE(ABORT,'synthetic insert refusal'); END;")?;
    assert!(settle_resolved_conflict_baseline(&mut db,&mut baseline,path,&prior,next.clone()).is_err());
    assert_eq!(baseline,original);assert_eq!(observe_conflict_baseline_tree(&db,&baseline,path)?,prior);
    db.execute_batch("DROP TRIGGER refuse_conflict;")?;
    settle_resolved_conflict_baseline(&mut db,&mut baseline,path,&prior,next.clone())?;
    assert_eq!(baseline.get(path),Some(&next));assert!(!baseline.contains_key(child));assert!(baseline.contains_key(alias));
    assert_eq!(exact_baseline_raw(&db,alias)?,alias_raw);assert!(exact_baseline_raw(&db,child)?.is_none());
    // Independent empty prior is also valid for a new file/file conflict.
    let new="root/fresh";let absent=observe_conflict_baseline_tree(&db,&baseline,new)?;assert!(absent.is_empty());
    settle_resolved_conflict_baseline(&mut db,&mut baseline,new,&absent,next)?;
    assert!(baseline.contains_key(new));
    Ok(())
}

/// Match the exact local baseline key and slash-delimited descendants, just
/// as the in-memory BTreeMap does. Remote display-name case is not consulted.
fn delete_baseline_tree_exact(db:&Connection,path:&str)->Result<()> {
    let prefix=format!("{path}/");
    let encoding:String=db.query_row("PRAGMA encoding",[],|r|r.get(0))?;
    match encoding.as_str(){
        // UTF-8 BINARY compares bytes. '/' (0x2f) is immediately followed
        // by '0' (0x30), so this indexed half-open range is exact.
        "UTF-8"=>{
            let end=format!("{path}0");
            db.execute("DELETE FROM wps_base WHERE path COLLATE BINARY=?1 OR (path COLLATE BINARY>=?2 AND path COLLATE BINARY<?3)",params![path,prefix,end])?;
        }
        // UTF-16LE BINARY byte ordering can admit a non-slash code unit
        // whose low byte is 0x2f. Compare the exact encoded prefix instead.
        "UTF-16le"|"UTF-16be"=>{
            db.execute("DELETE FROM wps_base WHERE path COLLATE BINARY=?1 OR substr(CAST(path AS BLOB),1,length(CAST(?2 AS BLOB)))=CAST(?2 AS BLOB)",params![path,prefix])?;
        }
        _=>bail!("WPS baseline database encoding unavailable"),
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn baseline_tree_exact_prefix_preserves_case_wildcard_and_unicode_aliases()->Result<()> {
    for encoding in ["UTF-8","UTF-16le","UTF-16be"] {
        // Constant synthetic in-memory test encodings only; production never
        // changes database encoding or collation.
        let mut db=Connection::open_in_memory()?;
        db.execute_batch(match encoding {
            "UTF-8"=>"PRAGMA encoding='UTF-8';",
            "UTF-16le"=>"PRAGMA encoding='UTF-16le';",
            "UTF-16be"=>"PRAGMA encoding='UTF-16be';",
            _=>unreachable!(),
        })?;
        db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;")?;
        let actual_encoding:String=db.query_row("PRAGMA encoding",[],|r|r.get(0))?;
        assert_eq!(actual_encoding,encoding);
        for target in ["root/Target","root/%_A","羊/é"] {
            let paths=[target.to_owned(),format!("{target}/child"),format!("{target}/深/💡"),
                format!("{target}-sibling"),format!("{target}0"),format!("{target}įforeign"),
                format!("{}/alias",target.to_lowercase()),format!("{}/foreign",target.to_uppercase()),
                "root/zzA/foreign".to_owned()];
            let mut baseline=BTreeMap::new();
            for (id,path) in paths.into_iter().enumerate(){
                if baseline.contains_key(&path){continue}
                let base=Baseline::dir(1,id as i64+2,1,&path,10,1);
                db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![path,serde_json::to_string(&base)?])?;
                baseline.insert(path,base);
            }
            let mut expected=baseline.clone();
            expected.retain(|path,_|path!=target&&!is_descendant(path,target));
            let next=Baseline::dir(1,2,1,target,11,2);
            replace_baseline_tree_atomic(&mut db,&mut baseline,target,next.clone())?;
            expected.insert(target.to_owned(),next);
            assert_eq!(baseline,expected);
            fn stored(db:&Connection)->Result<BTreeMap<String,Baseline>> {
                let mut q=db.prepare("SELECT path,data FROM wps_base")?;
                let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
                let mut out=BTreeMap::new();
                for row in rows{let(path,raw)=row?;out.insert(path,serde_json::from_str(&raw)?);}
                Ok(out)
            }
            assert_eq!(stored(&db)?,expected);
            delete_baseline_tree_exact(&db,target)?;
            expected.remove(target);
            assert_eq!(stored(&db)?,expected);
            db.execute("DELETE FROM wps_base",[])?; // own in-memory test only
        }
    }
    Ok(())
}

/// Settle an already verified transfer's baseline as one SQLite transaction.
/// This is not a filesystem compare-and-swap or remote mutation receipt.
/// Retain the prior raw baseline and in-memory projection on SQL failure.
fn replace_baseline_tree_atomic(db:&mut Connection,baseline:&mut BTreeMap<String,Baseline>,path:&str,value:Baseline)->Result<()> {
    let data=serde_json::to_string(&value)?;
    let tx=db.transaction()?;
    delete_baseline_tree_exact(&tx,path)?;
    tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",params![path,data])?;
    tx.commit()?;
    remove_baseline_subtree(baseline, path);
    baseline.insert(path.to_owned(),value);
    Ok(())
}

#[cfg(test)]
#[test]
fn paired_baseline_replace_rolls_back_raw_and_memory_on_insert_failure()->Result<()> {
    let mut db=Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;")?;
    let mut baseline=BTreeMap::new();
    for (path,id) in [("root/target",2),("root/target/child",3),("root/target-other",4),("root/target-other/child",5)] {
        let base=Baseline::dir(1,id,1,path,10,1);
        let raw=serde_json::to_string(&base)?;
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![path,raw])?;
        baseline.insert(path.to_owned(),base);
    }
    fn raw_rows(db:&Connection)->Result<BTreeMap<String,String>> {
        let mut q=db.prepare("SELECT path,data FROM wps_base ORDER BY path")?;
        let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<BTreeMap<_,_>>>()?)
    }
    fn memory_rows(baseline:&BTreeMap<String,Baseline>)->Result<BTreeMap<String,String>> {
        baseline.iter().map(|(path,base)|Ok((path.clone(),serde_json::to_string(base)?))).collect()
    }
    let before=raw_rows(&db)?;
    assert_eq!(memory_rows(&baseline)?,before);
    let next=Baseline::dir(1,2,1,"target",11,2);
    db.execute_batch("CREATE TRIGGER refuse_replacement BEFORE INSERT ON wps_base WHEN NEW.path='root/target' BEGIN SELECT RAISE(ABORT,'synthetic insert refusal'); END;")?;
    assert!(replace_baseline_tree_atomic(&mut db,&mut baseline,"root/target",next.clone()).is_err());
    assert_eq!(raw_rows(&db)?,before);
    assert_eq!(memory_rows(&baseline)?,before);
    db.execute_batch("DROP TRIGGER refuse_replacement;")?;
    replace_baseline_tree_atomic(&mut db,&mut baseline,"root/target",next.clone())?;
    let mut expected=before;
    expected.remove("root/target/child");
    expected.insert("root/target".into(),serde_json::to_string(&next)?);
    assert_eq!(raw_rows(&db)?,expected);
    assert_eq!(memory_rows(&baseline)?,expected);
    Ok(())
}

/// O(log N + K_children) replacement for `baseline.retain(|k, _| k != path && !is_descendant(k, path))`.
fn remove_baseline_subtree<V>(baseline: &mut BTreeMap<String, V>, path: &str) {
    baseline.remove(path);
    let prefix = format!("{path}/");
    let to_remove: Vec<String> = baseline
        .range::<str, _>((
            std::ops::Bound::Included(prefix.as_str()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(k, _)| k.starts_with(&prefix))
        .map(|(k, _)| k.clone())
        .collect();
    for k in to_remove {
        baseline.remove(&k);
    }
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
    #[test]
    fn explicit_wps_path_rules_hold_before_workspace_or_account_legacy_unchanged() {
        let make = |rule: Option<&str>| {
            let mut options = BTreeMap::from([
                ("scope".into(), "folders".into()),
                ("folders".into(), "21:99".into()),
                ("transform_compress".into(), "gzip".into()),
            ]);
            if let Some(rule) = rule { options.insert("transform_rules".into(), rule.into()); }
            Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend:"wps".into(), options, credentials:BTreeMap::new() }
        };
        let legacy = serde_json::to_value(Options::from_config(&make(None)).unwrap()).unwrap();
        for empty in ["", "   ", "[]"] {
            assert_eq!(serde_json::to_value(Options::from_config(&make(Some(empty))).unwrap()).unwrap(), legacy);
        }
        for nonempty in [
            r#"[{"kind":"directory","path":"Folder/Vault","patch":{"encrypt":true}}]"#,
            r#"[{"kind":"file","path":"Folder/public.bin","patch":{"compress":"off"}}]"#,
        ] {
            let parsed = serde_json::to_value(Options::from_config(&make(Some(nonempty))).unwrap()).unwrap();
            assert_eq!(parsed, legacy);
        }
        assert!(Options::from_config(&make(Some("not-json"))).is_err());
    }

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
    fn unreadable_baseline_rows_never_lower_encryption_evidence(){
        let state=tempfile::tempdir().unwrap();
        let plain=serde_json::to_string(&Baseline::dir(1,2,0,"dir",0,1)).unwrap();
        let mut db=Connection::open(state.path().join("wps-sync.db")).unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
        db.execute("INSERT INTO wps_base VALUES('root/dir',?1)",[&plain]).unwrap();
        let evidence=||cloudsync_base::sync_autorepair::workspace_has_encrypted_files(Some(state.path()));
        load_baseline_rows(&mut db,state.path(),"binding",None).unwrap();
        assert!(!evidence(),"a fully readable plain baseline is not encrypted");

        db.execute("INSERT INTO wps_base VALUES('root/secret','{truncated')",[]).unwrap();
        // The second start sees only what the first one could read.
        for start in 1..=2{
            let rows=load_baseline_rows(&mut db,state.path(),"binding",None).unwrap();
            assert_eq!(rows.keys().collect::<Vec<_>>(),["root/dir"]);
            assert!(evidence(),"start {start} dropped the evidence");
        }
    }

    #[test]
    fn encryption_key_is_not_replaced_while_a_row_may_be_encrypted(){
        let mut file=Baseline::dir(1,2,0,"a",0,1);file.kind="file".into();
        let mut row=|codec:Option<&str>|{file.stored_codec=codec.map(Into::into);serde_json::to_string(&file).unwrap()};
        let (plain,crypt,none,auto)=(row(Some("plain")),row(Some("zstd+crypt")),row(None),row(Some("auto")));
        let open=|data:&str|{
            let state=tempfile::tempdir().unwrap();
            let db=Connection::open(state.path().join("wps-sync.db")).unwrap();
            db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
            db.execute("INSERT INTO wps_base VALUES('root/a',?1)",[data]).unwrap();
            (state,db)
        };
        let refused=|db:&Connection|key_change_refused(db,Some("old"),Some("new")).unwrap();
        let mut wrong=Vec::new();
        for (name,data,expected) in [("plain",plain.as_str(),false),("encrypted",&crypt,true),("no codec",&none,true),("auto",&auto,true),("undecodable","{truncated",true)]{
            let (state,mut db)=open(data);
            if refused(&db)!=expected{wrong.push(format!("{name} row"));}
            // Loading drops the undecodable row, but not the file it described.
            for start in 1..=2{
                load_baseline_rows(&mut db,state.path(),"binding",Some("old".into())).unwrap();
                if refused(&db)!=expected{wrong.push(format!("{name} after start {start}"));}
                if cloudsync_base::sync_autorepair::workspace_has_encrypted_files(Some(state.path()))!=expected{wrong.push(format!("{name} evidence after start {start}"));}
            }
            assert!(!key_change_refused(&db,Some("old"),Some("old")).unwrap());
            assert!(!key_change_refused(&db,Some("old"),None).unwrap());
        }
        assert!(wrong.is_empty(),"{wrong:?}");
        // The reason and the way out reach the user unshortened, also through
        // the desktop's coded startup error.
        use super::super::startup;
        for error in [anyhow::anyhow!(KEY_CHANGE_REFUSED),startup::explicit(startup::Stage::Transforms,startup::Code::TransformMismatch).context(KEY_CHANGE_REFUSED)]{
            assert_eq!(startup::safe_error_detail(&error).as_deref(),Some(KEY_CHANGE_REFUSED));
        }

        // Without a key, rows without a codec are no evidence of encryption.
        let (state,mut db)=open(&none);
        load_baseline_rows(&mut db,state.path(),"binding",None).unwrap();
        assert!(!cloudsync_base::sync_autorepair::workspace_has_encrypted_files(Some(state.path())));

        // Everything was decrypted since: a new key is allowed again.
        let (state,mut db)=open(&crypt);
        load_baseline_rows(&mut db,state.path(),"binding",None).unwrap();
        db.execute("UPDATE wps_base SET data=?1",[&plain]).unwrap();
        load_baseline_rows(&mut db,state.path(),"binding",None).unwrap();
        assert!(!refused(&db));
    }

    #[test]
    fn rebuilt_index_keeps_last_known_encryption_evidence(){
        let state=tempfile::tempdir().unwrap();
        cloudsync_base::db_recovery::save_lkg_meta(state.path(),&cloudsync_base::db_recovery::LkgMeta{backend:"wps".into(),has_encrypted_files:true,..Default::default()});
        let mut db=Connection::open(state.path().join("wps-sync.db")).unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
        for start in 1..=2{
            assert!(load_baseline_rows(&mut db,state.path(),"binding",None).unwrap().is_empty());
            assert!(cloudsync_base::sync_autorepair::workspace_has_encrypted_files(Some(state.path())),"start {start} dropped the evidence");
        }
    }

    #[test]
    fn index_rebuild_holds_on_staged_or_unverifiable_work(){
        use cloudsync_base::db_recovery::RebuildSafety::SafeNonDeletingRebuild;
        let mut wrong=Vec::new();
        for case in ["idle","staged","history","history unreadable","blocks","source journal","source journal unreadable","durable marker","durable check error"]{
            let t=tempfile::tempdir().unwrap();
            // The internal index lives inside the staging directory.
            let w=Workspace::open(t.path(),&t.path().join(model::WORK).join(model::INTERNAL_INDEX)).unwrap();
            let history=w.state.join("wps-upload-history-v1");
            match case{
                "staged"=>fs::create_dir(w.work.join("wps-replace-1")).unwrap(),
                "history"=>{fs::create_dir(&history).unwrap();fs::write(history.join("1.revision"),b"x").unwrap();}
                "history unreadable"=>fs::write(&history,b"not a directory").unwrap(),
                "blocks"=>fs::write(w.state.join("wps-block-cache.json"),b"{}").unwrap(),
                "source journal"=>{let p=w.state.join("wps-upload-source-v2");fs::create_dir(&p).unwrap();fs::write(p.join("pending.json"),b"{}").unwrap();}
                "source journal unreadable"=>fs::write(w.state.join("wps-upload-source-v2"),b"not a directory").unwrap(),
                "durable marker"=>fs::write(w.state.join(".cloudsync-state-v1"),b"malformed witness").unwrap(),
                _=>{}
            }
            if (index_rebuild_safety(&w,||{if case=="durable check error"{bail!("synthetic unavailable durable authority")}else{wps365_sdk::client::has_durable_block_evidence_for_rebuild(&w.state)}})==SafeNonDeletingRebuild)!=(case=="idle"){wrong.push(case);}
        }
        assert!(wrong.is_empty(),"{wrong:?}");
    }

    #[test]
    fn explicit_wps_path_rules_never_use_legacy_pathless_raw_shortcut(){
        assert!(pathless_ordinary_transfer_shortcut(false,false));
        assert!(!pathless_ordinary_transfer_shortcut(true,false));
        assert!(!pathless_ordinary_transfer_shortcut(false,true));
        assert!(!pathless_ordinary_transfer_shortcut(true,true));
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
        let config = Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options: options.clone(), credentials: BTreeMap::new() };
        assert!(Options::from_config(&config).is_err());
        options.insert("folders".into(), "2438391622:401509158112".into());
        let parsed = Options::from_config(&Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options: options.clone(), credentials: BTreeMap::new() }).unwrap();
        assert_eq!(parsed.check_seconds, 60);
        assert!(parsed.delete_remote && parsed.delete_local);
        options.insert("check_seconds".into(), "2".into());
        assert!(Options::from_config(&Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() }).is_err());
    }

    #[test]
    fn legacy_wps_boolean_defaults_and_explicit_pairs_preserve_each_direction() {
        let make=|remote:Option<&str>,local:Option<&str>,cloud:Option<&str>| {
            let mut options=BTreeMap::new();
            for (key,value) in [("delete_remote",remote),("delete_local",local),("cloud_files",cloud)] {
                if let Some(value)=value{options.insert(key.to_owned(),value.to_owned());}
            }
            Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend:"wps".into(),options,credentials:BTreeMap::new() }
        };
        for (remote,local,cloud,expected) in [
            (None,None,None,(true,true,false)),
            (Some("false"),Some("false"),Some("true"),(false,false,true)),
            (Some("true"),Some("true"),Some("false"),(true,true,false)),
            (Some("false"),None,None,(false,true,false)),
            (None,Some("false"),None,(true,false,false)),
            (Some("  NO "),Some("YeS"),Some("1"),(false,true,true)),
            (Some(" ON "),Some("0"),Some("off"),(true,false,false)),
        ]{
            let parsed=Options::from_config(&make(remote,local,cloud)).unwrap();
            assert_eq!((parsed.delete_remote,parsed.delete_local,parsed.cloud_files),expected);
            let roundtrip:Options=serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
            assert_eq!((roundtrip.delete_remote,roundtrip.delete_local,roundtrip.cloud_files),expected);
        }
        for (remote,local,cloud) in [
            (Some(""),None,None),(None,Some("maybe"),None),(None,None,Some("invalid")),
        ]{assert!(Options::from_config(&make(remote,local,cloud)).is_err());}
        // The old serde schema also independently defaults missing booleans.
        let old=Options::from_config(&make(None,None,None)).unwrap();
        let mut raw=serde_json::to_value(&old).unwrap();
        for field in ["delete_remote","delete_local","cloud_files"]{raw.as_object_mut().unwrap().remove(field);}
        let decoded:Options=serde_json::from_value(raw).unwrap();
        assert!(decoded.delete_remote&&decoded.delete_local&&!decoded.cloud_files);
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
                    let config = Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() };
                    let err = Options::from_config(&config).err().expect("incomplete, ambiguous or unqualified mode must be rejected");
                    assert!(err.to_string().contains("WPS deletion policy is unsupported by this version"));
                }
            }
        }
        for (remote, local, expected_remote, expected_local) in [("false", "true", false, true), ("true", "false", true, false)] {
            let mut options = BTreeMap::new();
            options.insert("delete_remote".into(), remote.into());
            options.insert("delete_local".into(), local.into());
            let parsed = Options::from_config(&Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() }).unwrap();
            assert_eq!((parsed.delete_remote, parsed.delete_local), (expected_remote, expected_local));
        }
        let parsed = Options::from_config(&Config { processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options: BTreeMap::new(), credentials: BTreeMap::new() }).unwrap();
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

#[cfg(test)]
#[test]
fn history_copy_volume_reserve_is_checked_without_fixed_file_threshold(){
    assert_eq!(HistoryCopyReserve{percent:5,minimum_bytes:0}.bytes(101).unwrap(),6);
    assert_eq!(HistoryCopyReserve{percent:5,minimum_bytes:900}.bytes(1000).unwrap(),900);
    assert_eq!(HistoryCopyReserve{percent:0,minimum_bytes:0}.bytes(u64::MAX).unwrap(),0);
    assert_eq!(HistoryCopyReserve{percent:100,minimum_bytes:0}.bytes(u64::MAX).unwrap(),u64::MAX);
    assert!(HistoryCopyReserve{percent:101,minimum_bytes:0}.bytes(100).is_err());
}

#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
mod path_history_tests;

#[cfg(all(test,windows))]
mod history_private_stage_actual_caller_tests{
    use super::*;
    use std::io::{Cursor,Write};
    use protocol_digest::Digest;
    use wps365_sdk::{CompressModeV2,TransformV2,TransformConfigV2,HistoryDownloadBudget,HistoryPrivateStage,RcloneCrypt};
    use wps365_sdk::client::publish_history_copy_from_declared_stream_v2;
    use wps365_sdk::transform::{gzip_compress,zstd_compress};
    fn sha(bytes:&[u8])->String{
        protocol_digest::Sha1::digest(bytes).iter().map(|b|format!("{b:02x}")).collect()
    }
    fn encode_fixture(data:&[u8],compress:CompressModeV2,encrypt:bool)->Result<Vec<u8>>{
        // Actual existing streaming codecs in memory only, tiny synthetic fixture.
        let mut compressed=Vec::new();
        match compress{
            CompressModeV2::Off=>compressed.extend_from_slice(data),
            CompressModeV2::Gzip=>{gzip_compress(Cursor::new(data),&mut compressed,3)?;},
            CompressModeV2::Zstd=>{zstd_compress(Cursor::new(data),&mut compressed,3)?;},
        }
        if encrypt{
            let mut encrypted=Vec::new();
            RcloneCrypt::new("synthetic-caller-key",None)?.encrypt(Cursor::new(compressed),&mut encrypted)?;
            Ok(encrypted)
        }else{Ok(compressed)}
    }
    fn transform(compress:CompressModeV2,encrypt:bool,key:&str)->Result<TransformV2>{
        TransformV2::new(TransformConfigV2{encrypt,compress,crypt_password:if encrypt{key.into()}else{String::new()},
            crypt_password2:None,gzip_level:3})
    }
    fn target(root:&Path,name:&str)->Result<HistoryCopyTarget>{
        // Test owns only this temporary local directory; no actual WPS/account.
        HistoryCopyTarget::prepare(&root.join(name),HistoryCopyReserve{percent:0,minimum_bytes:0})
    }
    fn finish_stage(stage:HistoryPrivateStageOwner<'_>)->Result<()>{
        let path=stage.path.clone();stage.verify_directory()?;
        ensure!(fs::read_dir(&path)?.next().is_none(),"owned history stages not completely cleaned");
        drop(stage);ensure!(!path.exists(),"owned private history directory cleanup failed");Ok(())
    }
    // Exercise the real protected same-volume owner, not a generic test
    // tempfile. The data path is allowed one final unpublished stage only.
    struct SingleHistoryStage<'a,'b>{
        inner:&'a HistoryPrivateStageOwner<'b>, created:std::cell::Cell<usize>,
    }
    impl HistoryPrivateStage for SingleHistoryStage<'_,'_>{
        fn checkpoint(&self,output:&Path,remaining:u64)->Result<()>{self.inner.checkpoint(output,remaining)}
        fn decode_capacity(&self,output:&Path,limit:u64)->Result<u64>{self.inner.decode_capacity(output,limit)}
        fn create(&self)->Result<tempfile::NamedTempFile>{
            self.created.set(self.created.get()+1);
            ensure!(self.created.get()==1,"historical copy attempted an additional wire or decode stage");
            self.inner.create()
        }
        fn verify(&self,file:&tempfile::NamedTempFile)->Result<()>{self.inner.verify(file)}
        fn discard(&self,file:&tempfile::NamedTempFile)->Result<()>{self.inner.discard(file)}
        fn publish(&self,file:tempfile::NamedTempFile,output:&Path)->Result<()>{self.inner.publish(file,output)}
    }
    struct RaceAtPublish<'a,'b>(&'a HistoryPrivateStageOwner<'b>);
    impl HistoryPrivateStage for RaceAtPublish<'_,'_>{
        fn checkpoint(&self,output:&Path,remaining:u64)->Result<()>{self.0.checkpoint(output,remaining)}
        fn create(&self)->Result<tempfile::NamedTempFile>{self.0.create()}
        fn verify(&self,file:&tempfile::NamedTempFile)->Result<()>{self.0.verify(file)}
        fn discard(&self,file:&tempfile::NamedTempFile)->Result<()>{self.0.discard(file)}
        fn publish(&self,file:tempfile::NamedTempFile,output:&Path)->Result<()>{
            // Actual deliberately owned destination race; the production
            // publisher must refuse to replace this concurrent file.
            let mut sentinel=fs::OpenOptions::new().write(true).create_new(true).open(output)?;
            sentinel.write_all(b"concurrent local sentinel")?;sentinel.sync_all()?;drop(sentinel);
            self.0.publish(file,output)
        }
    }
    #[test]
    fn history_private_stage_actual_caller_preserves_destination_and_cleans_failure_stages()->Result<()>{
        let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;
        let bytes=b"synthetic historical content and checksum".repeat(2048);
        let budget=HistoryDownloadBudget::from_peak(3*1024*1024);
        for (i,(compress,encrypt)) in [
            (CompressModeV2::Off,false),(CompressModeV2::Gzip,false),(CompressModeV2::Zstd,false),
            (CompressModeV2::Off,true),(CompressModeV2::Gzip,true),(CompressModeV2::Zstd,true),
        ].into_iter().enumerate(){
            let stored=encode_fixture(&bytes,compress,encrypt)?;
            let active=if compress==CompressModeV2::Off&&!encrypt{None}
                else{Some(transform(compress,encrypt,"synthetic-caller-key")?)};
            let t=target(&root,&format!("success-{i}"))?;
            let stage=HistoryPrivateStageOwner::new(&t)?;
            stage.verify_directory()?;
            let counted=SingleHistoryStage{inner:&stage,created:std::cell::Cell::new(0)};
            publish_history_copy_from_declared_stream_v2(Cursor::new(&stored),stored.len() as i64,&sha(&stored),
                active.as_ref(),&t.output,budget,&counted)?;
            assert_eq!(counted.created.get(),1);
            ensure!(fs::read(&t.output)?==bytes,"actual private stage published wrong content");
            finish_stage(stage)?;
        }
        let stored=encode_fixture(&bytes,CompressModeV2::Gzip,true)?;
        let wrong=transform(CompressModeV2::Gzip,true,"synthetic-wrong-caller-key")?;
        let t=target(&root,"wrong-key")?;let stage=HistoryPrivateStageOwner::new(&t)?;
        assert!(publish_history_copy_from_declared_stream_v2(Cursor::new(&stored),stored.len() as i64,&sha(&stored),
            Some(&wrong),&t.output,budget,&stage).is_err());
        assert!(!t.output.exists());finish_stage(stage)?;

        let mut broken=encode_fixture(&bytes,CompressModeV2::Zstd,false)?;
        *broken.last_mut().context("empty synthetic frame")?^=1;
        let zstd=transform(CompressModeV2::Zstd,false,"")?;
        let t=target(&root,"corrupt-checksum")?;let stage=HistoryPrivateStageOwner::new(&t)?;
        assert!(publish_history_copy_from_declared_stream_v2(Cursor::new(&broken),broken.len() as i64,&sha(&broken),
            Some(&zstd),&t.output,budget,&stage).is_err());
        assert!(!t.output.exists());finish_stage(stage)?;

        let valid=encode_fixture(&bytes,CompressModeV2::Gzip,false)?;
        let gzip=transform(CompressModeV2::Gzip,false,"")?;
        let t=target(&root,"wrong-stored-digest")?;let stage=HistoryPrivateStageOwner::new(&t)?;
        assert!(publish_history_copy_from_declared_stream_v2(Cursor::new(&valid),valid.len() as i64,&"0".repeat(40),
            Some(&gzip),&t.output,budget,&stage).is_err());
        assert!(!t.output.exists());finish_stage(stage)?;

        let low=HistoryDownloadBudget{max_logical_bytes:1,..budget};
        let t=target(&root,"too-much-decoded-data")?;let stage=HistoryPrivateStageOwner::new(&t)?;
        assert!(publish_history_copy_from_declared_stream_v2(Cursor::new(&valid),valid.len() as i64,&sha(&valid),
            Some(&gzip),&t.output,low,&stage).is_err());
        assert!(!t.output.exists());finish_stage(stage)?;

        let t=target(&root,"race-existing-target")?;let stage=HistoryPrivateStageOwner::new(&t)?;
        let race=RaceAtPublish(&stage);
        assert!(publish_history_copy_from_declared_stream_v2(Cursor::new(&valid),valid.len() as i64,&sha(&valid),
            Some(&gzip),&t.output,budget,&race).is_err());
        assert_eq!(fs::read(&t.output)?,b"concurrent local sentinel");
        finish_stage(stage)?;
        Ok(())
    }
}

#[cfg(all(test,windows))]
#[test]
fn saved_seed_only_original_same_bytes_replaced_after_scan_is_refused()->Result<()>{
    use std::io::Write;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;
    let path=t.path().join("source.bin");
    let retained=t.path().join("retained-original.bin");
    let bytes=b"synthetic identical bytes";
    let mut first=fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
    first.write_all(bytes)?;first.sync_all()?;drop(first);
    let meta=fs::symlink_metadata(&path)?;
    let entry=Entry{kind:"file".into(),size:meta.len(),hash:blake3::hash(bytes).to_hex().to_string(),
        file_key:model::file_key(&path,&meta),..Entry::default()};
    assert!(!entry.file_key.is_empty());
    {
        let (qualified,physical)=seed_only_open_original(&path,&entry)?;
        assert!(!physical.is_empty());
        drop(qualified);
    }
    // The old ordinary object still exists under a different own fixture name.
    fs::rename(&path,&retained)?;
    let mut replacement=fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
    replacement.write_all(bytes)?;replacement.sync_all()?;drop(replacement);
    let old_key=model::file_key(&retained,&fs::symlink_metadata(&retained)?);
    let new_key=model::file_key(&path,&fs::symlink_metadata(&path)?);
    assert_eq!(old_key,entry.file_key);assert!(!new_key.is_empty());assert_ne!(new_key,entry.file_key);
    assert_eq!(fs::read(&retained)?.as_slice(),bytes);
    assert_eq!(fs::read(&path)?.as_slice(),bytes);
    assert!(seed_only_open_original(&path,&entry).is_err());
    assert_eq!(model::file_key(&retained,&fs::symlink_metadata(&retained)?),old_key);
    assert_eq!(model::file_key(&path,&fs::symlink_metadata(&path)?),new_key);
    assert_eq!(fs::read(&retained)?.as_slice(),bytes);
    assert_eq!(fs::read(&path)?.as_slice(),bytes);
    Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn saved_seed_only_upload_no_copy_held_source_and_metadata_only_revision()->Result<()>{
    use std::io::{Read,Write};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;
    let root=t.path().join("root");
    let state=t.path().join("state");
    cloudsync_base::managed_local_security::create_private(&root)?;
    cloudsync_base::managed_local_security::create_private(&state)?;
    let selected=root.join("SeedFolder");
    cloudsync_base::managed_local_security::create_private(&selected)?;
    let work_dir=root.join(model::WORK);
    cloudsync_base::managed_local_security::create_private(&work_dir)?;
    let file_name="synthetic-seed-nocopy.bin";
    let file_path=selected.join(file_name);
    // 256 KiB synthetic payload (< 20 MiB saved-seed bound).
    let payload:Vec<u8>=(0..262_144u32).map(|i|((i.wrapping_mul(31))&0xff) as u8).collect();
    fs::write(&file_path,&payload)?;
    let expected_hash=blake3::hash(&payload).to_hex().to_string();
    let expected_size=payload.len() as u64;
    let meta=fs::symlink_metadata(&file_path)?;
    let entry=Entry{
        kind:"file".into(),
        size:expected_size,
        hash:expected_hash.clone(),
        modified:meta.modified()?.duration_since(UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64,
        file_key:model::file_key(&file_path,&meta),
        ..Entry::default()
    };

    // Open owned saved-seed workspace + DB + transfer_intent authority.
    let (w,owner)=Workspace::open_existing_wps_seed_only(&root,&state)?;
    let db_path=w.state.join("wps-sync.db");
    let mut db=Connection::open(&db_path)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS wps_upload_revision(
             id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,
             parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,
             expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,
             hash TEXT NOT NULL,size INTEGER NOT NULL,
             confirmed_id INTEGER,confirmed_ver INTEGER
         );"
    )?;
    let binding=blake3::hash(b"synthetic-seed-binding").to_hex().to_string();
    db.execute("INSERT INTO wps_meta(key,value) VALUES('binding',?1)",[&binding])?;

    let scope=SeedOnlyScope::new(file_name.into(),None,None,None,vec![])?;
    let selected_root=Root{display:"SeedFolder".into(),group_id:101,folder_id:202};
    let rel_path=format!("{}/{}",selected_root.display,file_name);

    // Count files in .cloudsync-work and state before opening source.
    let work_entries_before:Vec<_>=fs::read_dir(&w.work)?.filter_map(|e|e.ok()).map(|e|e.file_name()).collect();
    let archive_dir=w.state.join("wps-upload-history-v1");
    assert!(!archive_dir.exists());

    // 1. Open via shared non-interfering StableUploadSource + seed-only parent lease (no snapshot_local copy).
    let parent_lease=owner.hold_seed_only_child_directory(&w.path(&selected_root.display)?)?;
    let canonical_source=w.path(&rel_path)?;
    let stable=Arc::new(cloudsync_base::upload_source::StableUploadSource::open(&canonical_source)?);
    let mut reader=stable.open_reader()?;
    seed_only_held_path_matches(&reader,&canonical_source)?;
    assert_eq!(stable.legacy_file_key(),entry.file_key);
    assert_eq!(stable.len(),expected_size);

    // Bounded read directly from the held source handle (no temp file written).
    let mut input=cloudsync_transfer_io::file::Reader::new(&reader,0)?;
    let mut proof=cloudsync_transfer_io::source::ContentProofObserver::new(expected_size);
    let mut buf=vec![0u8;64*1024];
    loop{
        let n=input.read(&mut buf)?;
        if n==0{break;}
        proof.observe(&buf[..n])?;
    }
    drop(input);
    let digest=proof.finish()?.digest();
    assert_eq!(digest.bytes,expected_size);
    assert_eq!(blake3::Hash::from_bytes(digest.blake3).to_hex().as_str(),expected_hash);

    // Verify zero extra files in .cloudsync-work and zero physical archive dir!
    let work_entries_after:Vec<_>=fs::read_dir(&w.work)?.filter_map(|e|e.ok()).map(|e|e.file_name()).collect();
    assert_eq!(work_entries_before,work_entries_after,"saved-seed upload must not write a full-source snapshot in .cloudsync-work");
    assert!(!archive_dir.exists(),"saved-seed upload must not create wps-upload-history-v1 physical archive");

    // 2. Non-interfering shared read: another handle can still open and read the source file.
    {
        let mut concurrent_reader=fs::File::open(&file_path)?;
        let mut first_byte=[0u8;1];
        concurrent_reader.read_exact(&mut first_byte)?;
        assert_eq!(first_byte[0],payload[0]);
    }

    // 3. SeedOnlyHeldOriginal verifies intact source AND metadata-only transfer_intent::Journal works without physical .revision.
    let mut held=SeedOnlyHeldOriginal{stable:stable.clone(),_parent:parent_lease,path:canonical_source.clone(),entry:entry.clone()};
    held.verify(&canonical_source,&expected_hash,expected_size)?;

    let r=UploadRevision{id:uuid::Uuid::new_v4().simple().to_string(),hash:expected_hash.clone(),size:expected_size};
    let generation=Some(stable.generation_fingerprint()?);
    let evidence=transfer_intent::Source::new(&r,&rel_path,&entry.file_key,selected_root.group_id,selected_root.folder_id,file_name,0,0,generation,false,entry.modified,None)?;
    let mut journal=transfer_intent::Journal::open(&w,&db,true)?.context("journal unavailable")?;
    journal.prepare(&evidence)?;
    let tx=db.transaction()?;
    tx.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![r.id,rel_path,selected_root.group_id,selected_root.folder_id,file_name,0i64,0i64,r.hash,r.size])?;
    tx.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",params![format!("upload_source_v2_{}",r.id),serde_json::to_string(&evidence)?])?;
    tx.commit()?;
    assert!(metadata_only_upload_revision(&db,&r.id)?);
    assert!(!archive_dir.exists(),"staging metadata-only saved-seed revision must not create physical .revision archive");

    // 4. Verify the held reader can be read from offset 0 again (as upload_seed_only_observed_exact does).
    let mut sdk_reader=cloudsync_transfer_io::file::Reader::new(&reader,0)?;
    let mut again=Vec::new();
    sdk_reader.read_to_end(&mut again)?;
    drop(sdk_reader);
    assert_eq!(again.len() as u64,expected_size);
    assert_eq!(blake3::hash(&again).to_hex().as_str(),expected_hash);
    let _=&mut reader;

    // 5. Concurrent modification is detected and fails closed!
    {
        let mut f=fs::OpenOptions::new().write(true).open(&file_path)?;
        f.write_all(&[payload[0]^0xff])?;
        f.sync_all()?;
    }
    assert!(stable.verify_unchanged().is_err(),"concurrent source mutation must fail closed");
    assert!(held.verify(&canonical_source,&expected_hash,expected_size).is_err(),"SeedOnlyHeldOriginal must reject mutated source");
    let _=scope;
    Ok(())
}

#[cfg(test)]
#[test]
fn saved_seed_only_preupload_projection_changed_is_refused_before_fixture_action()->Result<()>{
    use std::cell::Cell;
    let retained=Root{display:seed_only_local_component("Synthetic-Folder",22)?,group_id:11,folder_id:22};
    let unchanged=Root{display:seed_only_local_component("Synthetic-Folder",22)?,group_id:11,folder_id:22};
    let renamed=Root{display:seed_only_local_component("Synthetic-Renamed",22)?,group_id:11,folder_id:22};
    let recased=Root{display:seed_only_local_component("synthetic-folder",22)?,group_id:11,folder_id:22};
    // Pure contract only: the production call must independently reobserve
    // its actual selected folder immediately before upload. No network here.
    let calls=Cell::new(0);
    let gate=|observed:&Root|->Result<()>{
        seed_only_require_same_root(&retained,observed)?;
        calls.set(calls.get()+1);
        Ok(())
    };
    assert!(gate(&renamed).is_err());assert!(gate(&recased).is_err());assert_eq!(calls.get(),0);
    gate(&unchanged)?;assert_eq!(calls.get(),1);
    Ok(())
}


// Contract fixture only: no migration or ordinary provider grant. The eventual
// real caller must construct this evidence from held physical files and bounded
// authenticated same-version readback, not from a list match or caller flags.
#[cfg(test)]
mod recovered_observation_transaction_fixture {
    use super::*;

    #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
    struct Witness {
        schema:u32, owner_binding:String, pending_id:String, path:String,
        group:i64, parent:i64, name:String, expected_id:i64, expected_version:i64,
        observed_id:i64, observed_version:i64, bytes:u64, logical_hash:String,
        archive_hash:String, local_hash:String, stored_sha1:String, readback_sha1:String,
        readback_blake3:String, archive_physical:String, local_physical:String,
        metadata_before_after_exact:bool, transform_off:bool,
        provenance:String,
    }
    fn fixture_db()->Connection {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("
         CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);
         CREATE TABLE fixture_schema(version INTEGER NOT NULL CHECK(version=1),owner_binding TEXT NOT NULL);
         CREATE TABLE fixture_recovered_observation(pending_id TEXT PRIMARY KEY,evidence TEXT NOT NULL,provenance TEXT NOT NULL CHECK(provenance='observed_content_verified'));
         CREATE TABLE fixture_observed_baseline_link(path TEXT PRIMARY KEY,pending_id TEXT NOT NULL UNIQUE);
        ").unwrap();
        db.execute("INSERT INTO fixture_schema VALUES(1,?1)",[blake3::hash(b"synthetic owner").to_hex().to_string()]).unwrap();db
    }
    fn witness()->Witness {
        use protocol_digest::Digest;
        let hash=blake3::hash(b"synthetic recovered bytes").to_hex().to_string();
        let sha1=::hex::encode(protocol_digest::Sha1::digest(b"synthetic recovered bytes"));
        Witness{schema:1,owner_binding:blake3::hash(b"synthetic owner").to_hex().to_string(),
            pending_id:"original-pending".into(),path:"root/file".into(),group:3,parent:4,name:"file".into(),
            expected_id:11,expected_version:7,observed_id:11,observed_version:8,
            bytes:b"synthetic recovered bytes".len() as u64,logical_hash:hash.clone(),archive_hash:hash.clone(),local_hash:hash.clone(),
            stored_sha1:sha1.clone(),readback_sha1:sha1,readback_blake3:hash,
            archive_physical:"0000000000000001:00000000000000000000000000000001".into(),
            local_physical:"0000000000000001:00000000000000000000000000000002".into(),
            metadata_before_after_exact:true,transform_off:true,provenance:"observed_content_verified".into()}
    }
    fn seed_pending(db:&Connection,w:&Witness) {
        db.execute("INSERT INTO wps_upload_revision VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,NULL)",
            params![w.pending_id,w.path,w.group,w.parent,w.name,w.expected_id,w.expected_version,w.logical_hash,w.bytes]).unwrap();
    }
    fn fixture_record(db:&mut Connection,w:&Witness,stop_before_link:bool)->Result<()> {
        let hex=|s:&str,n:usize| s.len()==n&&s.bytes().all(|x|x.is_ascii_hexdigit());
        let physical=|s:&str|s.split_once(':').is_some_and(|(volume,id)|hex(volume,16)&&hex(id,32));
        ensure!(w.schema==1&&w.provenance=="observed_content_verified"&&hex(&w.owner_binding,64)&&
            w.group>0&&w.parent>=0&&w.observed_id>0&&w.observed_version>0&&w.bytes<=20*1024*1024&&
            ((w.expected_id==0&&w.expected_version==0)||(w.expected_id==w.observed_id&&w.expected_version>0&&w.observed_version>w.expected_version))&&
            hex(&w.logical_hash,64)&&w.archive_hash==w.logical_hash&&w.local_hash==w.logical_hash&&
            hex(&w.stored_sha1,40)&&w.readback_sha1==w.stored_sha1&&w.readback_blake3==w.logical_hash&&physical(&w.archive_physical)&&physical(&w.local_physical)&&
            w.archive_physical!=w.local_physical&&w.metadata_before_after_exact&&w.transform_off,"fixture unverified evidence");
        let tx=db.transaction()?;
        let owner:(u32,String)=tx.query_row("SELECT version,owner_binding FROM fixture_schema",[],|r|Ok((r.get(0)?,r.get(1)?)))?;ensure!(owner.0==w.schema&&owner.1==w.owner_binding,"fixture schema or owner unknown");
        let exact:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2 AND group_id=?3 AND parent_id=?4 AND remote_name=?5 AND expected_id=?6 AND expected_ver=?7 AND hash=?8 AND size=?9 AND confirmed_id IS NULL AND confirmed_ver IS NULL)",params![w.pending_id,w.path,w.group,w.parent,w.name,w.expected_id,w.expected_version,w.logical_hash,w.bytes],|r|r.get(0))?;
        ensure!(exact,"fixture original pending row changed");
        let evidence=serde_json::to_string(w)?;
        let prior:Option<String>=tx.query_row("SELECT evidence FROM fixture_recovered_observation WHERE pending_id=?1",[&w.pending_id],|r|r.get(0)).optional()?;
        if let Some(prior)=prior {
            ensure!(prior==evidence,"fixture conflicting recovered observation");
            let linked:Option<String>=tx.query_row("SELECT pending_id FROM fixture_observed_baseline_link WHERE path=?1",[&w.path],|r|r.get(0)).optional()?;
            ensure!(linked.as_deref()==Some(w.pending_id.as_str()),"fixture prior provenance link missing");
        } else {
            tx.execute("INSERT INTO fixture_recovered_observation VALUES(?1,?2,'observed_content_verified')",params![w.pending_id,evidence])?;
            ensure!(!stop_before_link,"fixture deliberate precommit interruption");
            tx.execute("INSERT INTO fixture_observed_baseline_link VALUES(?1,?2)",params![w.path,w.pending_id])?;
        }
        tx.commit()?;Ok(())
    }
    fn counts(db:&Connection)->(i64,i64,i64) {
        (db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT COUNT(*) FROM fixture_recovered_observation",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT COUNT(*) FROM fixture_observed_baseline_link",[],|r|r.get(0)).unwrap())
    }
    #[test]
    fn recovered_observation_transaction_preserves_original_pending_and_rolls_back_incomplete_link() {
        let mut db=fixture_db();let w=witness();seed_pending(&db,&w);
        assert_eq!(counts(&db),(1,0,0));
        assert!(fixture_record(&mut db,&w,true).is_err());assert_eq!(counts(&db),(1,0,0));
        fixture_record(&mut db,&w,false).unwrap();assert_eq!(counts(&db),(1,1,1));
        fixture_record(&mut db,&w,false).unwrap();assert_eq!(counts(&db),(1,1,1));
        let mut changed=w.clone();changed.observed_version+=1;
        assert!(fixture_record(&mut db,&changed,false).is_err());assert_eq!(counts(&db),(1,1,1));
        assert_eq!(db.query_row("SELECT provenance FROM fixture_recovered_observation",[],|r|r.get::<_,String>(0)).unwrap(),"observed_content_verified");
        let pending:(Option<i64>,Option<i64>)=db.query_row("SELECT confirmed_id,confirmed_ver FROM wps_upload_revision",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(pending,(None,None));
    }
    #[test]
    fn recovered_observation_refuses_changed_scope_identity_and_bytes_without_writes() {
        let mut db=fixture_db();let w=witness();seed_pending(&db,&w);
        for wrong in [
            Witness{parent:99,..w.clone()},Witness{observed_id:99,..w.clone()},Witness{owner_binding:"f".repeat(64),..w.clone()},Witness{readback_blake3:"d".repeat(64),..w.clone()},
            Witness{observed_version:7,..w.clone()},Witness{archive_hash:"c".repeat(64),..w.clone()},
            Witness{metadata_before_after_exact:false,..w.clone()},Witness{local_physical:w.archive_physical.clone(),..w.clone()},
            Witness{transform_off:false,..w.clone()},Witness{schema:2,..w.clone()},
        ] {assert!(fixture_record(&mut db,&wrong,false).is_err());assert_eq!(counts(&db),(1,0,0));}
    }
}

#[cfg(test)]
mod wps_recycle_capability_v1_tests{
    use super::*;
    #[test]
    fn unqualified_restore_descriptor_never_advertises_active_mode_support(){
        let actual=serde_json::to_value(wps_recycle_capabilities_v1()).unwrap();
        let object=actual.as_object().unwrap();
        assert_eq!(object.len(),8);
        assert_eq!(actual,serde_json::json!({"schema":1,"provider":"wps","explicit_off":true,
            "local_recycle_exact":false,"remote_recycle_exact":false,"recycle_restore_exact":false,
            "remote_permanent_exact":false,"restore_status":"unsupported"}));
        let old=Options::from_config(&Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options:BTreeMap::new(),credentials:BTreeMap::new()}).unwrap();
        assert!(old.delete_local&&old.delete_remote);
        let serialized=serde_json::to_value(old).unwrap();
        assert!(serialized.get("recycle_restore_exact").is_none());
    }
    #[test]
    fn exact_off_changes_only_its_direction_and_padded_off_is_rejected(){
        let make=|options:BTreeMap<String,String>|Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options,credentials:BTreeMap::new()};
        let mut local_off=BTreeMap::new();
        local_off.insert("delete_local_mode".into(),"off".into());
        local_off.insert("delete_remote".into(),"false".into());
        let parsed=Options::from_config(&make(local_off)).unwrap();
        assert!(!parsed.delete_local&&!parsed.delete_remote);

        let mut remote_off=BTreeMap::new();
        remote_off.insert("delete_remote_mode".into(),"off".into());
        remote_off.insert("delete_local".into(),"true".into());
        let parsed=Options::from_config(&make(remote_off)).unwrap();
        assert!(!parsed.delete_remote&&parsed.delete_local);

        for padded in [" off","off "]{
            let mut options=BTreeMap::new();
            options.insert("delete_local_mode".into(),padded.into());
            options.insert("delete_remote".into(),"true".into());
            assert!(Options::from_config(&make(options)).is_err());
        }
    }
}

#[cfg(test)]
mod explicit_wps_deletion_modes_regression{
    use super::*;
    #[test]
    fn explicit_off_preserves_legacy_shape_and_active_modes_remain_unqualified(){
        let make=|options:BTreeMap<String,String>|Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"wps".into(),options,credentials:BTreeMap::new()};
        let old=Options::from_config(&make(BTreeMap::new())).unwrap();
        assert!(old.delete_remote&&old.delete_local);
        let old_json=serde_json::to_value(&old).unwrap();
        let restored:Options=serde_json::from_value(old_json.clone()).unwrap();
        assert!(restored.delete_remote&&restored.delete_local);
        let mut explicit=BTreeMap::new();
        explicit.insert("delete_remote_mode".into(),"off".into());
        explicit.insert("delete_local_mode".into(),"off".into());
        let parsed=Options::from_config(&make(explicit.clone())).unwrap();
        assert!(!parsed.delete_remote&&!parsed.delete_local);
        let value=serde_json::to_value(&parsed).unwrap();
        assert_eq!(value.get("delete_remote"),Some(&serde_json::json!(false)));
        assert_eq!(value.get("delete_local"),Some(&serde_json::json!(false)));
        assert_eq!(value.as_object().unwrap().keys().collect::<Vec<_>>(),old_json.as_object().unwrap().keys().collect::<Vec<_>>());
        assert!(value.get("delete_remote_mode").is_none()&&value.get("delete_local_mode").is_none());
        let mut ambiguous=explicit.clone();ambiguous.insert("delete_local".into(),"false".into());
        assert!(Options::from_config(&make(ambiguous)).is_err());
        for key in ["delete_local_mode","delete_remote_mode"]{
            for mode in ["recycle","permanent","unknown",""]{
                let mut values=explicit.clone();values.insert(key.into(),mode.into());
                assert!(Options::from_config(&make(values)).is_err());
            }
        }
        // New mode key on one direction never rewrites another legacy bool.
        let mut mixed=BTreeMap::new();mixed.insert("delete_local_mode".into(),"off".into());
        mixed.insert("delete_remote".into(),"false".into());
        let mut incomplete=mixed.clone();incomplete.remove("delete_remote");
        assert!(Options::from_config(&make(incomplete)).is_err());
        let mixed=Options::from_config(&make(mixed)).unwrap();
        assert!(!mixed.delete_remote&&!mixed.delete_local);
    }
}
#[cfg(test)]
mod local_recycle_workspace_restart_guard_tests{
    use super::*;
    #[test]
    fn active_recycle_intent_blocks_placeholder_startup_before_cloud_mutation(){
        for requested in [false,true]{
            for owned in [false,true]{
                assert!(ordinary_recycle_startup_allowed(false,requested,owned));
                assert_eq!(ordinary_recycle_startup_allowed(true,requested,owned),!requested&&!owned);
            }
        }
    }
    #[test]
    fn durable_recycle_armed_without_receipt_reopens_and_shields_original_not_sibling(){
        // Fresh owner-provisioned synthetic database only. This models a
        // committed arm with lost/rolled-back receipt, not an actual Shell
        // invocation or original-provider restore. Exercise real readers and
        // known snapshot classification without opening any WPS client.
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("recycle-armed.sqlite");
        let scope="a".repeat(64);
        let data=Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:"b".repeat(64),size:5,
            local_mtime:1,local_file_key:"1:3".into(),group_id:1,remote_id:3,parent_id:2,remote_name:"file".into(),
            fver:4,remote_mtime:2,remote_size:5,fsha:"c".repeat(40)};
        let base_data=serde_json::to_string(&data).unwrap();
        let full="0000000000000001:02020202020202020202020202020202";
        let nonce="d".repeat(32);
        let baseline_path="root/tree/file";
        {
            let mut db=Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
            db.execute_batch(LOCAL_RECYCLE_SHIELD_DDL).unwrap();
            db.execute("INSERT INTO wps_meta VALUES('binding',?1)",[&scope]).unwrap();
            db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![baseline_path,base_data]).unwrap();
            let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
            tx.execute("INSERT INTO wps_local_recycle_intent_v1 VALUES(?1,?2,1,2,3,4,'file',?3,'1:3',?4,?5,5,?6,'armed-unknown',NULL)",
                params![baseline_path,scope,base_data,full,data.hash,nonce]).unwrap();
            tx.commit().unwrap();
            // Receipt write began but did not commit: emulate rollback on
            // interrupted acknowledgement. The already-durable arm survives.
            let interrupted=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
            interrupted.execute("UPDATE wps_local_recycle_intent_v1 SET phase='observed-current-only',receipt_digest=?1",[&"e".repeat(64)]).unwrap();
            drop(interrupted);
        }
        for _ in 0..2 {
            let db=Connection::open(&path).unwrap();
            let mut shield=LocalRecycleShield::load(&db).unwrap();
            let saved:String=db.query_row("SELECT data FROM wps_base WHERE path=?1",[baseline_path],|r|r.get(0)).unwrap();
            assert_eq!(saved,base_data);
            let stored:(String,Option<String>,String)=db.query_row("SELECT phase,receipt_digest,base_data FROM wps_local_recycle_intent_v1",[],
                |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!(stored,("armed-unknown".into(),None,base_data.clone()));
            let mut baseline=BTreeMap::new();
            baseline.insert(baseline_path.into(),serde_json::from_str::<Baseline>(&saved).unwrap());
            baseline.insert("root/tree".into(),Baseline::dir(1,2,0,"tree",1,1));
            let mut remote=BTreeMap::new();
            remote.insert("root".into(),RemoteNode{path:"root".into(),group_id:1,id:0,parent_id:-1,kind:"dir".into(),
                remote_name:"root".into(),size:0,mtime:0,fver:0,fsha:String::new(),is_root:true});
            remote.insert("root/tree".into(),RemoteNode{path:"root/tree".into(),group_id:1,id:2,parent_id:0,kind:"dir".into(),
                remote_name:"tree".into(),size:0,mtime:1,fver:1,fsha:String::new(),is_root:false});
            remote.insert("root/tree/remote-alias".into(),RemoteNode{path:"root/tree/remote-alias".into(),group_id:1,id:3,parent_id:2,
                kind:"file".into(),remote_name:"remote-alias".into(),size:5,mtime:3,fver:5,fsha:"c".repeat(40),is_root:false});
            let mut local=BTreeMap::new();
            local.insert("root/tree".into(),Entry{kind:"dir".into(),..Entry::default()});
            let recovered=Entry{kind:"file".into(),file_key:"1:3".into(),hash:"b".repeat(64),size:5,..Entry::default()};
            local.insert("root/tree/local-alias".into(),recovered.clone());
            let sibling=Entry{kind:"file".into(),file_key:"1:4".into(),hash:"b".repeat(64),size:5,..Entry::default()};
            local.insert("root/tree/sibling".into(),sibling.clone());
            shield.project_baseline(&baseline).unwrap();
            shield.project_current(&local,&remote).unwrap();
            shield.seal_topology(&baseline,&local,&remote,&[Root{display:"root".into(),group_id:1,folder_id:0}]).unwrap();
            // Both original identity channels follow the object across names.
            // Hash equality alone does not mark an unrelated sibling.
            for blocked in [baseline_path,"root/tree/local-alias","root/tree/remote-alias"]{
                assert!(shield.retain_baseline(blocked)&&shield.path_direct(blocked));
            }
            assert!(shield.retain_baseline("root/tree")&&!shield.path_direct("root/tree"));
            assert!(!shield.retain_baseline("root/tree/sibling"));
            // Actual plan's earlier shield gate prevents this otherwise
            // ordinary missing-remote UploadNew; sibling stays eligible.
            assert!(matches!(restore_remote_file_action("root/tree/local-alias",&recovered,None,None),Action::UploadNew{..}));
            assert!(matches!(restore_remote_file_action("root/tree/sibling",&sibling,None,None),Action::UploadNew{..}));
            assert!(planned_upload_target("root/tree/sibling",false,None).unwrap().is_none());
            assert!(shield.target("different",1,99,"renamed",3));
            assert!(!shield.target("different",9,99,"renamed",3));
            assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_local_recycle_intent_v1",[],|r|r.get::<_,i64>(0)).unwrap(),1);
            assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path=?1",[baseline_path],|r|r.get::<_,String>(0)).unwrap(),base_data);
        }
    }
    #[test]
    fn scoped_recycle_intent_retains_exact_paths_aliases_and_stable_parent_siblings(){
        let db=Connection::open_in_memory().unwrap();
        assert!(!LocalRecycleShield::load(&db).unwrap().active());
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE wps_local_recycle_intent_v1(path TEXT,scope TEXT,group_id INTEGER,parent_id INTEGER,remote_id INTEGER,remote_ver INTEGER,remote_name TEXT,local_key TEXT,phase TEXT)").unwrap();
        let scope="a".repeat(64);
        db.execute("INSERT INTO wps_meta VALUES('binding',?1)",[&scope]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_err()); // even empty compatible-column schema is unqualified
        db.execute_batch("DROP TABLE wps_local_recycle_intent_v1").unwrap();
        db.execute_batch(LOCAL_RECYCLE_SHIELD_DDL).unwrap();
        assert!(!LocalRecycleShield::load(&db).unwrap().active());
        for phase in ["armed-unknown","no-request","observed-current-only","fully-deleted-incident"]{
            db.execute("DELETE FROM wps_local_recycle_intent_v1",[]).unwrap();
            let data=Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:"b".repeat(64),size:5,
                local_mtime:1,local_file_key:"1:3".into(),group_id:1,remote_id:3,parent_id:2,remote_name:"file".into(),
                fver:4,remote_mtime:2,remote_size:5,fsha:"c".repeat(40)};
            let base_data=serde_json::to_string(&data).unwrap();
            let full="0000000000000001:02020202020202020202020202020202";
            let nonce="d".repeat(32);let receipt=(phase=="observed-current-only").then(||"e".repeat(64));
            db.execute("INSERT INTO wps_local_recycle_intent_v1 VALUES('root/tree/file',?1,1,2,3,4,'file',?2,'1:3',?3,?4,5,?5,?6,?7)",
                params![scope,base_data,full,data.hash,nonce,phase,receipt]).unwrap();
            let mut shield=LocalRecycleShield::load(&db).unwrap();
            let mut baseline=BTreeMap::new();let mut local=BTreeMap::new();let mut remote=BTreeMap::new();
            baseline.insert("root/tree".into(),Baseline::dir(1,2,0,"tree",1,1));
            let tree=RemoteNode{path:"root/tree".into(),group_id:1,id:2,parent_id:0,kind:"dir".into(),remote_name:"tree".into(),size:0,mtime:1,fver:1,fsha:String::new(),is_root:false};
            let root=RemoteNode{path:"root".into(),group_id:1,id:0,parent_id:-1,kind:"dir".into(),remote_name:"root".into(),size:0,mtime:0,fver:0,fsha:String::new(),is_root:true};
            remote.insert("root/tree".into(),tree.clone());remote.insert("root".into(),root);
            local.insert("root/tree".into(),Entry{kind:"dir".into(),..Entry::default()});
            local.insert("root/tree/restored-alias".into(),Entry{kind:"file".into(),file_key:"1:3".into(),..Entry::default()});
            shield.project_baseline(&baseline).unwrap();shield.project_current(&local,&remote).unwrap();
            let roots=[Root{display:"root".into(),group_id:1,folder_id:0}];
            shield.seal_topology(&baseline,&local,&remote,&roots).unwrap();
            assert!(shield.active()&&shield.path_direct("root/tree/file")&&shield.path_direct("root/tree/file/child"));
            assert!(shield.path_direct("root/tree/restored-alias"));
            assert!(shield.target("different",1,2,"file",99)&&shield.target("different",1,99,"renamed",3));
            assert!(!shield.target("different",9,2,"file",3));
            assert!(shield.retain_baseline("root/tree")&&!shield.path_direct("root/tree"));
            assert!(!shield.retain_baseline("root/tree/sibling")&&!shield.retain_baseline("root/tree-other"));
            remote.insert("root/tree".into(),RemoteNode{id:20,..tree});
            shield.seal_topology(&baseline,&local,&remote,&roots).unwrap();
            assert!(shield.path_direct("root/tree/sibling")&&!shield.path_direct("root/other"));
        }
        db.execute("UPDATE wps_local_recycle_intent_v1 SET nonce='bad'",[]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_err());
        db.execute("UPDATE wps_local_recycle_intent_v1 SET nonce=?1",["d".repeat(32)]).unwrap();
        db.execute("UPDATE wps_local_recycle_intent_v1 SET phase='observed-current-only',receipt_digest=NULL",[]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_err());
        db.execute("UPDATE wps_local_recycle_intent_v1 SET receipt_digest=?1",["e".repeat(64)]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_ok());
        db.execute("UPDATE wps_local_recycle_intent_v1 SET full_key='invalid'",[]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_err());
        db.execute("UPDATE wps_local_recycle_intent_v1 SET full_key='0000000000000001:02020202020202020202020202020202',base_data='invalid'",[]).unwrap();
        assert!(LocalRecycleShield::load(&db).is_err());
    }
}
// Detached owner seam, deliberately not called by the path-only Explorer feedback.
// Only a WPS owner with held full root/parent/item identities, fresh authenticated
// remote version and exact durable baseline/pending observations can supply it.
// No OS call, delete permission, public API or registration is granted here.
#[allow(dead_code)]
mod settled_placeholder_feedback {
    use super::*;
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    struct Physical { volume:u64, id:[u8;16] }
    impl Physical { fn valid(self)->bool { self.volume!=0 && self.id!=[0;16] } }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    struct OwnerEpoch { session:[u8;32], epoch:u64, sequence:u64 }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    enum DataAction { UploadCommitted, DownloadCommitted, Unsupported }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    enum Pending { VerifiedClear, Blocked, Unknown }
    #[derive(Clone,Debug,PartialEq,Eq)]
    struct HeldItem {
        root:Physical, parent:Physical, item:Physical,
        relative:String, file_key:String, placeholder_bytes:Vec<u8>,
        in_sync:bool, excluded:bool,
    }
    // These fields are inputs from the future trusted owner, not a UI request.
    // "committed" must denote an exact successful data action with settled
    // representation and durable baseline; cached pre-action listings are not enough.
    #[derive(Clone,Copy)]
    struct Observation<'a> {
        owner:OwnerEpoch, action:DataAction, representation_pending:bool,
        pending:Pending, held:&'a HeldItem, durable_baseline:&'a Baseline,
        remote:&'a RemoteNode,
    }
    #[derive(Clone,Debug,PartialEq,Eq)]
    struct SettledWitness { owner:OwnerEpoch, action:DataAction, held:HeldItem, baseline:Baseline }
    fn checked(observation:&Observation<'_>)->Option<SettledWitness> {
        let o=observation;
        let h=o.held;
        let b=o.durable_baseline;
        let r=o.remote;
        if o.owner.session==[0;32] || o.owner.epoch==0 || o.owner.sequence==0
            || o.action==DataAction::Unsupported || o.representation_pending
            || o.pending!=Pending::VerifiedClear || !h.in_sync || h.excluded
            || !h.root.valid() || !h.parent.valid() || !h.item.valid()
            || h.root.volume!=h.parent.volume || h.root.volume!=h.item.volume
            || h.item==h.root || h.item==h.parent
            || h.relative.is_empty() || h.relative.len()>4096
            || h.relative.contains(['\\',':'])
            || h.relative.split('/').any(|p|p.is_empty()||p=="."||p=="..")
            || h.file_key.is_empty() || h.file_key!=b.local_file_key
            || h.placeholder_bytes.is_empty() || h.placeholder_bytes.len()>4096
            || b.kind!="file" || r.kind!="file" || r.is_root || r.path!=h.relative
            || r.group_id<=0 || r.id<=0 || r.fver<=0 || r.parent_id<0
            || b.parent_id!=r.parent_id || b.remote_name!=r.remote_name
            || split_parent(&h.relative).1!=r.remote_name || r.fsha.is_empty()
            || !matches_base_remote(b,r) {
            return None;
        }
        let id=WpsIdentity::parsed(&h.placeholder_bytes).ok()?;
        if id.path!=h.relative || id.group_id!=r.group_id || id.file_id!=r.id
            || id.fver!=r.fver || id.size!=r.size || id.fsha!=r.fsha
            || !b.local_matches(&id.entry()) {
            return None;
        }
        Some(SettledWitness{owner:o.owner,action:o.action,held:h.clone(),baseline:b.clone()})
    }
    // Both private owner observations must match. Not an atomic lease: caller
    // must still retain handles and current context through native publication.
    fn settled(commit:&Observation<'_>,current:&Observation<'_>)->Option<SettledWitness>{
        let first=checked(commit)?;
        (checked(current)?==first).then_some(first)
    }
    // Future owner adapter must supply independently checked post-commit and
    // current observations. No default or production owner implementation.
    // The output is a queue admission candidate, never a shell acknowledgement.
    trait OwnerObservations {
        fn committed(&self,expected:OwnerEpoch)->Option<Observation<'_>>;
        fn current(&self,expected:&SettledWitness)->Option<Observation<'_>>;
    }
    fn offer_candidate(owner:&impl OwnerObservations,expected:OwnerEpoch,
        offer:impl FnOnce(SettledWitness)->bool)->bool{
        let Some(commit)=owner.committed(expected) else{return false;};
        if commit.owner!=expected{return false;}
        let Some(candidate)=checked(&commit) else{return false;};
        let Some(current)=owner.current(&candidate) else{return false;};
        let Some(verified)=settled(&commit,&current) else{return false;};
        offer(verified)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn wps_settled_id2_witness_requires_exact_owner_object_version_and_clear_pending() {
            let path="root/file.bin";
            let fsha="a".repeat(40);
            let id=WpsIdentity::new(path,3,7,2,1,100,&fsha);
            let mut local=id.entry();
            local.file_key="synthetic-full-file-key-only".into();
            let remote_file=WpsFile{id:7,groupid:3,parentid:5,fname:"file.bin".into(),fsize:1,ftype:"file".into(),mtime:100,fver:2,fsha:fsha.clone(),..WpsFile::default()};
            let baseline=Baseline::from_parts(&local,&remote_file,5);
            let remote=RemoteNode{path:path.into(),group_id:3,id:7,parent_id:5,kind:"file".into(),remote_name:"file.bin".into(),size:1,mtime:100,fver:2,fsha,is_root:false};
            let h=HeldItem{root:Physical{volume:1,id:[1;16]},parent:Physical{volume:1,id:[2;16]},item:Physical{volume:1,id:[3;16]},
                relative:path.into(),file_key:local.file_key,placeholder_bytes:serde_json::to_vec(&id).unwrap(),in_sync:true,excluded:false};
            let epoch=OwnerEpoch{session:[1;32],epoch:1,sequence:9};
            let commit=Observation{owner:epoch,action:DataAction::UploadCommitted,representation_pending:false,pending:Pending::VerifiedClear,
                held:&h,durable_baseline:&baseline,remote:&remote};
            assert!(settled(&commit,&commit).is_some());
            let mut replacement=h.clone();replacement.item.id=[4;16];
            let mut stale=Observation{held:&replacement,..commit};
            assert!(settled(&commit,&stale).is_none()); // identical placeholder bytes, different object
            let mut parent=h.clone();parent.parent.id=[5;16];
            stale.held=&parent;assert!(settled(&commit,&stale).is_none());
            stale.held=&h;stale.owner.sequence+=1;assert!(settled(&commit,&stale).is_none());
            stale.owner=epoch;stale.pending=Pending::Unknown;assert!(settled(&commit,&stale).is_none());
            stale.pending=Pending::Blocked;assert!(settled(&commit,&stale).is_none());
            stale.pending=Pending::VerifiedClear;stale.representation_pending=true;assert!(settled(&commit,&stale).is_none());
            stale.representation_pending=false;stale.action=DataAction::Unsupported;assert!(settled(&commit,&stale).is_none());
            stale.action=DataAction::UploadCommitted;
            let mut new_remote=remote.clone();new_remote.fver+=1;
            stale.remote=&new_remote;assert!(settled(&commit,&stale).is_none());
            let mut moved_remote=remote.clone();moved_remote.parent_id+=1;stale.remote=&moved_remote;assert!(settled(&commit,&stale).is_none());
            stale.remote=&remote;
            let mut changed_base=baseline.clone();changed_base.local_file_key="same-name-replacement".into();
            stale.durable_baseline=&changed_base;assert!(settled(&commit,&stale).is_none());
            stale.durable_baseline=&baseline;
            let mut dirty=h.clone();dirty.in_sync=false;stale.held=&dirty;assert!(settled(&commit,&stale).is_none());
            let mut excluded=h.clone();excluded.excluded=true;stale.held=&excluded;assert!(settled(&commit,&stale).is_none());
            stale.held=&h;assert!(settled(&commit,&stale).is_some());
            // Concrete in-memory owner/queue handoff. No actual shell or root.
            struct FixtureOwner<'a>{commit:Option<Observation<'a>>,current:Option<Observation<'a>>}
            impl OwnerObservations for FixtureOwner<'_>{
                fn committed(&self,_:OwnerEpoch)->Option<Observation<'_>>{self.commit}
                fn current(&self,_:&SettledWitness)->Option<Observation<'_>>{self.current}
            }
            let mut owner=FixtureOwner{commit:Some(commit),current:Some(stale)};
            let mut offered=Vec::new();
            assert!(offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            assert_eq!(offered.len(),1);assert_eq!(offered[0].held,h);
            // Queue rejection is not an acknowledgement and never retries.
            let mut reject_count=0;
            assert!(!offer_candidate(&owner,epoch,|_|{reject_count+=1;false}));
            assert_eq!(reject_count,1);
            owner.current=Some(Observation{held:&replacement,..stale});
            assert!(!offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            owner.current=Some(Observation{pending:Pending::Unknown,..stale});
            assert!(!offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            owner.current=Some(Observation{remote:&new_remote,..stale});
            assert!(!offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            owner.current=None;
            assert!(!offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            owner.current=Some(stale);owner.commit=None;
            assert!(!offer_candidate(&owner,epoch,|v|{offered.push(v);true}));
            owner.commit=Some(commit);
            let wrong_epoch=OwnerEpoch{epoch:2,..epoch};
            assert!(!offer_candidate(&owner,wrong_epoch,|v|{offered.push(v);true}));
            assert_eq!(offered.len(),1);
        }
    }
}

// Future physical observation seam. Only ordinary local objects are admitted.
// No Cf API, publisher, registration, content read, or owner issuance. A live
// WPS placeholder must remain HOLD until a CF-compatible held receipt exists.
#[cfg(windows)]
#[allow(dead_code)]
mod settled_ordinary_physical_observation {
    use super::*;
    use std::os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt},io::{AsRawHandle,FromRawHandle}};
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo,FILE_ID_INFO,GetFileInformationByHandleEx,GetFinalPathNameByHandleW,
        FILE_READ_ATTRIBUTES,FILE_READ_DATA,FILE_LIST_DIRECTORY,FILE_SHARE_READ,FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,FILE_ATTRIBUTE_REPARSE_POINT,FILE_ATTRIBUTE_DEVICE,
        FileStandardInfo,FILE_STANDARD_INFO,ReOpenFile
    };
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    struct Physical {volume:u64,id:[u8;16]}
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    struct Owner {session:[u8;32], epoch:u64, sequence:u64}
    #[derive(Clone,Debug,PartialEq,Eq)]
    struct Observation {owner:Owner,relative:String,ancestors:Vec<Physical>,item:Physical}
    struct HeldPair {metadata:fs::File,strong:fs::File}
    struct Lease {owner:Owner,relative:String,paths:Vec<PathBuf>,handles:Vec<HeldPair>}
    fn ordinary_metadata_supported(attrs:u32,is_directory:bool,is_file:bool,want_directory:bool)->bool{
        // Same unresolved attribute mask as existing cloud_windows SPECIAL_ATTRS:
        // REPARSE_POINT, OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS.
        const SPECIAL:u32=FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE|0x1000|0x40000|0x400000;
        attrs&SPECIAL==0 && if want_directory {is_directory&&!is_file}else{is_file&&!is_directory}
    }
    fn identity(handle:&fs::File,path:&Path,directory:bool)->Result<Physical>{
        let meta=handle.metadata()?;
        ensure!(ordinary_metadata_supported(meta.file_attributes(),meta.is_dir(),meta.is_file(),directory),
            "ordinary physical observation unavailable");
        let mut info:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandleEx(handle.as_raw_handle() as _,FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
            &&info.VolumeSerialNumber!=0&&info.FileId.Identifier!=[0;16],"full physical identity unavailable");
        let mut standard:FILE_STANDARD_INFO=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandleEx(handle.as_raw_handle() as _,FileStandardInfo,
            (&mut standard as *mut FILE_STANDARD_INFO).cast(),std::mem::size_of::<FILE_STANDARD_INFO>() as u32)}!=0
            &&standard.DeletePending==0&&(standard.Directory!=0)==directory
            &&(directory||standard.NumberOfLinks==1),"ordinary held object state unavailable");
        let mut final_name=vec![0u16;32768];
        let n=unsafe{GetFinalPathNameByHandleW(handle.as_raw_handle() as _,final_name.as_mut_ptr(),final_name.len() as u32,0)} as usize;
        let expected:Vec<u16>=path.as_os_str().encode_wide().collect();
        // Exact canonical spelling only. Case aliases/ambiguous normalization HOLD.
        ensure!(n>0&&n<final_name.len()&&final_name[..n]==expected,"held physical name differs");
        Ok(Physical{volume:info.VolumeSerialNumber,id:info.FileId.Identifier})
    }
    impl HeldPair {
        fn open(path:&Path,directory:bool)->Result<Self>{
            let flags=FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS;
            let metadata=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ).custom_flags(flags).open(path)?;
            let before=identity(&metadata,path,directory)?;
            // Ordinary no-follow observation only; metadata-only opens do not
            // establish a rename share restriction. R4 proved a direct directory
            // read/list lease in an owned NTFS scope, not a ReOpenFile directory.
            let strong=if directory{
                fs::OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
                    .share_mode(FILE_SHARE_READ).custom_flags(flags).open(path)?
            }else{
                let h=unsafe{ReOpenFile(metadata.as_raw_handle() as _,FILE_READ_DATA|FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ,flags)};
                if h==windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE{
                    return Err(std::io::Error::last_os_error().into())
                }
                // Successful ReOpenFile returns a separate owned handle.
                unsafe{fs::File::from_raw_handle(h as _)}
            };
            let pair=Self{metadata,strong};
            ensure!(pair.observe(path,directory)?==before,"held physical object changed during qualification");
            Ok(pair)
        }
        fn observe(&self,path:&Path,directory:bool)->Result<Physical>{
            let observed=identity(&self.metadata,path,directory)?;
            ensure!(identity(&self.strong,path,directory)?==observed,"held physical pair differs");
            // Independent no-follow name observation, metadata access only;
            // retained strong handle remains alive for the whole check.
            let named=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)?;
            ensure!(identity(&named,path,directory)?==observed&&identity(&self.metadata,path,directory)?==observed
                &&identity(&self.strong,path,directory)?==observed,"held physical name changed");
            Ok(observed)
        }
    }
    impl Lease {
        fn open(root:&Path,relative:&str,owner:Owner)->Result<Self>{
            ensure!(owner.session!=[0;32]&&owner.epoch>0&&owner.sequence>0&&
                model::valid_path(relative)&&root.is_absolute()&&root.canonicalize()?==root,
                "physical observation owner/path unavailable");
            let parts:Vec<&str>=relative.split('/').collect();
            ensure!(!parts.is_empty()&&parts.len()<=32,"physical observation depth");
            let mut paths=vec![root.to_owned()];
            for part in parts { paths.push(paths.last().context("ancestor")?.join(part)); }
            let mut handles=Vec::new();
            for (i,p) in paths.iter().enumerate(){
                let directory=i+1<paths.len();
                handles.push(HeldPair::open(p,directory)?);
            }
            let lease=Self{owner,relative:relative.to_owned(),paths,handles};
            lease.observe(owner)?;
            Ok(lease)
        }
        fn observe(&self,current:Owner)->Result<Observation>{
            ensure!(current==self.owner&&self.handles.len()==self.paths.len()&&self.handles.len()>=2,"physical owner changed");
            let mut all=Vec::new();
            for (i,(handle,path)) in self.handles.iter().zip(&self.paths).enumerate(){
                all.push(handle.observe(path,i+1<self.paths.len())?);
            }
            let item=all.pop().context("held item unavailable")?;
            ensure!(all.iter().all(|p|p.volume==item.volume&&*p!=item)
                &&all.iter().enumerate().all(|(i,p)|!all[..i].contains(p)),"physical root/ancestor mismatch");
            Ok(Observation{owner:current,relative:self.relative.clone(),ancestors:all,item})
        }
        fn matches(&self,expected:&Observation,current:Owner)->Result<()>{
            ensure!(self.observe(current)?==*expected,"physical observation changed");Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn ordinary_feedback_metadata_rejects_unresolved_cloud_and_foreign_reparse(){
            for attr in [0x400,0x1000,0x40000,0x400000,0x400|0x400000]{
                assert!(!ordinary_metadata_supported(attr|0x20,false,true,false));
                assert!(!ordinary_metadata_supported(attr|0x10,true,false,true));
            }
            assert!(ordinary_metadata_supported(0x20,false,true,false));
            assert!(ordinary_metadata_supported(0x10,true,false,true));
            assert!(!ordinary_metadata_supported(0x10,true,false,false));
            assert!(!ordinary_metadata_supported(0x20,false,true,true));
            assert!(!ordinary_metadata_supported(0,false,false,false));
        }
        #[test]
        #[ignore = "fresh independently qualified private ordinary NTFS scope only; no contents or CFAPI"]
        fn ordinary_held_feedback_pair_pins_root_intermediate_and_leaf()->Result<()>{
            ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off")
                &&std::env::var("CS_ORDINARY_HELD_PAIR_ARM").as_deref()==Ok("cs-own-held-pair-v1"),
                "explicit synthetic test scope required");
            let parent=std::env::temp_dir().canonicalize()?;
            cloudsync_base::managed_local_security::private_dir(&parent)?;
            cloudsync_base::managed_local_security::local_ntfs(&parent)?;
            let unique=tempfile::tempdir_in(&parent)?.keep().canonicalize()?;
            let owner=Owner{session:[19;32],epoch:1,sequence:1};
            let move_no_replace=|from:&Path,to:&Path|->std::io::Result<()>{
                let f=from.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
                let t=to.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
                if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(f.as_ptr(),t.as_ptr(),0)}==0{
                    Err(std::io::Error::last_os_error())
                }else{Ok(())}
            };
            for level in 0..3{
                let root=unique.join(format!("root-{level}"));
                cloudsync_base::managed_local_security::create_private(&root)?;
                let root=root.canonicalize()?;
                let mid=root.join("mid");
                fs::create_dir(&mid)?;
                let leaf=mid.join("empty.bin");
                drop(fs::OpenOptions::new().write(true).create_new(true).open(&leaf)?);
                let (from,to,next_root,next_relative)=match level{
                    0=>(root.clone(),unique.join("root-0-target"),unique.join("root-0-target"),"mid/empty.bin"),
                    1=>(mid.clone(),root.join("mid-target"),root.clone(),"mid-target/empty.bin"),
                    _=>(leaf.clone(),mid.join("empty-target.bin"),root.clone(),"mid/empty-target.bin"),
                };
                ensure!(fs::symlink_metadata(&to).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture target exists");
                let lease=Lease::open(&root,"mid/empty.bin",owner)?;
                let before=lease.observe(owner)?;
                ensure!(lease.matches(&before,Owner{epoch:2,..owner}).is_err(),"stale owner accepted");
                let error=move_no_replace(&from,&to).expect_err("held ordinary path rename succeeded");
                ensure!(matches!(error.raw_os_error(),Some(5|32)),"rename not denied by expected Windows condition");
                lease.matches(&before,owner)?;
                ensure!(fs::symlink_metadata(&to).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unexpected target");
                drop(lease);
                move_no_replace(&from,&to)?;
                ensure!(fs::symlink_metadata(&from).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"original name remains");
                let next_root=next_root.canonicalize()?;
                let after=Lease::open(&next_root,next_relative,owner)?.observe(owner)?;
                ensure!(after.ancestors==before.ancestors&&after.item==before.item,"released move changed physical identity");
            }
            Ok(())
        }
        #[test]
        #[ignore = "requires fresh independently qualified private ordinary NTFS test scope; no actual CFAPI"]
        fn ordinary_held_feedback_observation_rejects_replaced_item_parent_and_owner()->Result<()>{
            ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"explicit synthetic test scope required");
            let parent=std::env::temp_dir().canonicalize()?;
            cloudsync_base::managed_local_security::private_dir(&parent)?;
            cloudsync_base::managed_local_security::local_ntfs(&parent)?;
            let unique=tempfile::tempdir_in(&parent)?.keep();
            let root=unique.join("owned");
            cloudsync_base::managed_local_security::create_private(&root)?;
            cloudsync_base::managed_local_security::private_dir(&root)?;
            let root=root.canonicalize()?;
            fs::create_dir(root.join("parent"))?;
            let path=root.join("parent").join("item.bin");
            fs::write(&path,b"owned synthetic fixture")?;
            let owner=Owner{session:[7;32],epoch:1,sequence:1};
            let lease=Lease::open(&root,"parent/item.bin",owner)?;
            let first=lease.observe(owner)?;
            lease.matches(&first,owner)?;
            ensure!(lease.matches(&first,Owner{epoch:2,..owner}).is_err(),"stale owner accepted");
            ensure!(fs::rename(&path,root.join("parent").join("unexpected.bin")).is_err(),"held ordinary item rename succeeded");
            lease.matches(&first,owner)?;
            drop(lease);
            fs::rename(&path,root.join("parent").join("original.bin"))?;
            fs::write(&path,b"owned synthetic fixture")?;
            let replacement=Lease::open(&root,"parent/item.bin",owner)?;
            ensure!(replacement.matches(&first,owner).is_err(),"same bytes replacement accepted");
            let replacement_snapshot=replacement.observe(owner)?;
            drop(replacement);
            fs::rename(root.join("parent"),root.join("original-parent"))?;
            fs::create_dir(root.join("parent"))?;
            fs::write(&path,b"owned synthetic fixture")?;
            let moved_parent=Lease::open(&root,"parent/item.bin",owner)?;
            ensure!(moved_parent.matches(&replacement_snapshot,owner).is_err(),"parent replacement accepted");
            ensure!(moved_parent.observe(owner)?.ancestors!=replacement_snapshot.ancestors,"parent full identity unchanged");
            // Retain the unique owned fixture/evidence for independent post review.
            Ok(())
        }
    }
}

#[cfg(windows)]
#[path="retire_local_recovery.rs"]
mod retire_local_recovery;
#[cfg(windows)]
pub fn recover_retired_wps_local(record:&cloudsync_engine::workspaces::Registration,config:&Config,recovery:&cloudsync_engine::workspaces::RecoveryTarget)->Result<serde_json::Value>{
    let report=retire_local_recovery::recover_known(record,config,recovery)?;
    let complete=report.retained==0&&report.unknown==0&&report.remaining_observed==Some(0)
        &&report.unknown_remaining_observed==Some(0);
    let mut json=serde_json::to_value(report)?;
    json["schema"]=serde_json::json!(1);
    json["status"]=serde_json::json!(if record.cleanup_pending(){"retired_pending"}else if complete{"retired_recovered"}else{"retired_partial"});
    json["profile"]=serde_json::json!(&record.profile);
    Ok(json)
}

#[cfg(test)]
mod p0_sync_regression_tests {
    use super::*;

    #[test]
    fn transient_local_race_retry_wait_and_error_categories_are_well_behaved() {
        let sharing = anyhow::Error::new(std::io::Error::from_raw_os_error(32));
        assert!(is_transient_local_race(&sharing));
        assert_eq!(sync_error_category(&sharing), "transient-local-race");

        let mid_scan = anyhow!("local file changed since scan; retrying next pass: MoeTeam/a.jpg");
        assert!(is_transient_local_race(&mid_scan));

        let perm = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"));
        assert!(!is_transient_local_race(&perm));
        assert_eq!(sync_error_category(&perm), "local-io-permission-denied");
        assert_eq!(super::super::explorer_progress::failure_state(&perm), "permanent-error");
        let other = anyhow::Error::new(std::io::Error::other("other local error"));
        assert_eq!(sync_error_category(&other), "local-io");
        assert_eq!(super::super::explorer_progress::failure_state(&other), "retry");

        let rec_hold = anyhow!("WPS recursive remote directory deletion is not qualified; folder retained");
        assert!(!is_transient_local_race(&rec_hold));
        assert_eq!(sync_error_category(&rec_hold), "remote-directory-delete-hold");

        let interval = Duration::from_secs(60);
        assert_eq!(wps_retry_wait(interval, 0), Duration::from_secs(60));
        assert_eq!(wps_retry_wait(interval, 1), Duration::from_secs(10));
        assert_eq!(wps_retry_wait(interval, 2), Duration::from_secs(30));
        assert_eq!(wps_retry_wait(interval, 3), Duration::from_secs(120));
        assert_eq!(wps_retry_wait(interval, 20), Duration::from_secs(960));
    }

    #[test]
    fn phase_four_directory_deletes_sort_deepest_first() {
        let mut actions = vec![
            Action::DeleteRemoteDir { path: "MoeTeam/a".into() },
            Action::DeleteRemoteDir { path: "MoeTeam/a/b/c".into() },
            Action::DeleteRemoteDir { path: "MoeTeam/a/b".into() },
        ];
        actions.sort_by(|a, b| a.phase().cmp(&b.phase()).then_with(|| match a.phase() {
            1 => a.depth().cmp(&b.depth()).then_with(|| a.path().cmp(b.path())),
            4 => b.depth().cmp(&a.depth()).then_with(|| b.path().cmp(a.path())),
            0 => b.depth().cmp(&a.depth()),
            _ => a.path().cmp(b.path()),
        }));
        let ordered: Vec<&str> = actions.iter().map(Action::path).collect();
        assert_eq!(ordered, vec!["MoeTeam/a/b/c", "MoeTeam/a/b", "MoeTeam/a"]);
    }
}

#[cfg(all(test, windows, feature = "owned-wps-loopback-fixture"))]
mod out17a_live_owner_op11_and_checksumless_tests {
    use super::*;
    use cloudsync_formats::large_file_chunk_policy::{ExternalHashCompatibility, SplitSettingV2};
    use cloudsync_engine::owner_control_ipc::{
        HistoryEditWire, OwnerControlRole, PolicyEditCommand, PolicyEditWire, PolicyResult,
        RecycleEditWire,
    };
    use cloudsync_base::processor_family::ProcessorFamily;
    use cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute;
    use cloudsync_engine::workspaces::Registry;
    use protocol_digest::Digest as _;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    const GROUP_ID: i64 = 100;
    const ROOT_ID: i64 = 200;
    const OTHER_ROOT_ID: i64 = 201;
    const OWNER_USER_ID: i64 = 10001;
    const FOREIGN_USER_ID: i64 = 20002;
    const OWNER_COMPANY_ID: i64 = 1001;
    const OWNER_KSO: &str = "fixture-owner";
    const FIXTURE_KSO: &str = "fixture-fixed";
    const SYNTHETIC_CAPABLE_MOCK_DISCLAIMER: &str = "SYNTHETIC_CAPABLE_MOCK_ONLY: validates CloudSync client/sync boundary behavior when a mock accepts omitted prior file_sha1; does NOT prove real WPS V5 provider contract.";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ChecksumlessCreateUpdateMode {
        /// Strict server contract: rejects `PUT /api/v5/files/upload/create_update`
        /// with HTTP 400 whenever an existing-file update omits prior `file_sha1`.
        StrictDenied,
        /// Synthetic capable mock ONLY: accepts `create_update` without prior `file_sha1`
        /// when `file_id`/`file_version` match and new content `sha1`/`sha256` are valid.
        /// IMPORTANT: Does NOT prove the real WPS V5 server contract for omitting prior `file_sha1`.
        SyntheticCapableMockOnly,
    }

    #[derive(Clone, Debug)]
    struct MockNode {
        id: i64,
        group_id: i64,
        parent_id: i64,
        name: String,
        is_folder: bool,
        content: Vec<u8>,
        fver: i64,
        ctime: i64,
        mtime: i64,
    }

    impl MockNode {
        fn sha1(&self) -> String {
            if self.is_folder {
                String::new()
            } else {
                ::hex::encode(protocol_digest::Sha1::digest(&self.content))
            }
        }
        fn listing_json(&self, hide_sha: bool) -> Value {
            json!({
                "id": self.id,
                "groupid": self.group_id,
                "parentid": self.parent_id,
                "fname": self.name,
                "fsize": self.content.len() as i64,
                "ftype": if self.is_folder { "folder" } else { "file" },
                "ctime": self.ctime,
                "mtime": self.mtime,
                "fver": self.fver,
                "fsha": if hide_sha { String::new() } else { self.sha1() },
                "deleted": false,
            })
        }
        fn metadata_json(&self, hide_sha: bool) -> Value {
            json!({
                "fileid": self.id,
                "groupid": self.group_id,
                "parentid": self.parent_id,
                "fname": self.name,
                "fsize": self.content.len() as i64,
                "ftype": if self.is_folder { "folder" } else { "file" },
                "ctime": self.ctime,
                "mtime": self.mtime,
                "fver": self.fver,
                "fsha": if hide_sha { String::new() } else { self.sha1() },
                "deleted": false,
                "groupname": "Mock Team",
            })
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedHttpReq {
        method: String,
        path: String,
        query: Vec<(String, String)>,
        cookie: Option<String>,
    }

    #[derive(Clone, Debug)]
    struct PendingMockUpload {
        token: String,
        group_id: i64,
        parent_id: i64,
        name: String,
        size: usize,
        sha1: String,
        sha256: String,
        existing_id: Option<i64>,
        etag: String,
        uploaded: Option<Vec<u8>>,
    }

    struct MockWpsState {
        addr: SocketAddr,
        userid: i64,
        companyid: i64,
        expected_kso: String,
        reject_islogin_401: bool,
        nodes: BTreeMap<i64, MockNode>,
        next_id: i64,
        clock: i64,
        next_token: u64,
        empty_checksum_names: BTreeSet<String>,
        checksumless_mode: ChecksumlessCreateUpdateMode,
        pending_uploads: BTreeMap<String, PendingMockUpload>,
        requests: Vec<RecordedHttpReq>,
        create_update_bodies: Vec<Value>,
        strict_400_create_update_rejections: usize,
        upload_put_count: usize,
        commit_count: usize,
        blob_downloads: Vec<i64>,
        protocol_errors: Vec<String>,
    }

    struct MockHttpResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockHttpResponse {
        fn json(status: u16, value: Value) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: value.to_string().into_bytes(),
            }
        }
        fn with_header(mut self, k: &str, v: impl Into<String>) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    struct ParsedHttpReq {
        method: String,
        path: String,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl ParsedHttpReq {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
        fn query(&self, name: &str) -> Option<&str> {
            self.query
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        }
    }

    fn cookie_field<'a>(cookie: &'a str, key: &str) -> Option<&'a str> {
        cookie
            .split(';')
            .map(str::trim)
            .find_map(|part| part.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.trim()))
    }

    fn read_http_req(stream: &mut TcpStream) -> std::io::Result<Option<ParsedHttpReq>> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte)? {
                0 => return Ok(None),
                _ => {
                    buf.push(byte[0]);
                    if buf.len() > 64 * 1024 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "loopback headers too large",
                        ));
                    }
                }
            }
        }
        let head = std::str::from_utf8(&buf)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 headers"))?;
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("/");
        let (path, query_raw) = target.split_once('?').unwrap_or((target, ""));
        let query = if query_raw.is_empty() {
            Vec::new()
        } else {
            reqwest::Url::parse(&format!("http://127.0.0.1/?{query_raw}"))
                .map(|u| u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect())
                .unwrap_or_default()
        };
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_owned();
                let v = v.trim().to_owned();
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.parse::<usize>().unwrap_or(0);
                }
                headers.push((k, v));
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            stream.read_exact(&mut body)?;
        }
        Ok(Some(ParsedHttpReq {
            method,
            path: path.to_owned(),
            query,
            headers,
            body,
        }))
    }

    fn write_http_resp(stream: &mut TcpStream, resp: &MockHttpResponse) -> std::io::Result<()> {
        let reason = match resp.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        write!(stream, "HTTP/1.1 {} {}\r\n", resp.status, reason)?;
        for (k, v) in &resp.headers {
            write!(stream, "{k}: {v}\r\n")?;
        }
        write!(
            stream,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            resp.body.len()
        )?;
        stream.write_all(&resp.body)?;
        stream.flush()
    }

    fn handle_loopback_wps(state: &Arc<Mutex<MockWpsState>>, req: &ParsedHttpReq) -> MockHttpResponse {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let cookie = req.header("cookie").map(str::to_owned);
        st.requests.push(RecordedHttpReq {
            method: req.method.clone(),
            path: req.path.clone(),
            query: req.query.clone(),
            cookie: cookie.clone(),
        });

        let needs_auth = !req.path.starts_with("/blob/") && !req.path.starts_with("/upload/");
        if needs_auth {
            let raw_cookie = cookie.as_deref().unwrap_or("");
            let valid = cookie_field(raw_cookie, "wps_sid") == Some("test")
                && cookie_field(raw_cookie, "kso_sid") == Some(st.expected_kso.as_str());
            if !valid || (req.path == "/api/v3/islogin" && st.reject_islogin_401) {
                return MockHttpResponse::json(
                    401,
                    json!({"result": "userNotLogin", "msg": "foreign or rejected session cookie"}),
                );
            }
        }

        let parts: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
        let outcome: std::result::Result<MockHttpResponse, String> = (|| match (req.method.as_str(), parts.as_slice()) {
            ("GET", ["api", "v3", "islogin"]) => Ok(MockHttpResponse::json(
                200,
                json!({
                    "result": "ok",
                    "userid": st.userid,
                    "companyid": st.companyid,
                    "account_num": st.userid,
                    "is_company_account": true,
                    "is_plus": true,
                    "loginmode": "company",
                }),
            )),
            ("POST", ["passport", "secure", "api", "grant_token"]) => {
                let kso = st.expected_kso.clone();
                Ok(MockHttpResponse::json(200, json!({"result": "ok"}))
                    .with_header("Set-Cookie", format!("kso_sid={kso}; Path=/; HttpOnly"))
                    .with_header("Set-Cookie", "exp=600; Path=/; Max-Age=600")
                    .with_header("Set-Cookie", "nexp=600; Path=/; Max-Age=600"))
            }
            ("GET", ["api", "v3", "events", "status_info"]) => Ok(MockHttpResponse::json(
                200,
                json!({"result": "ok", "groups": [{"id": GROUP_ID, "last_event": st.clock}]}),
            )),
            ("GET", ["3rd", "plus", "groups", "v1", "companies", _, "users", "self", "groups", "private"]) => {
                Ok(MockHttpResponse::json(200, json!({"result": "ok", "groups": []})))
            }
            ("GET", ["api", "v5", "groups"]) => {
                let offset = req.query("offset").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                let groups = if offset == 0 {
                    json!([{
                        "id": GROUP_ID,
                        "group_id": GROUP_ID,
                        "corpid": st.companyid,
                        "company_id": st.companyid,
                        "name": "Mock Team",
                        "type": "team",
                        "group_type": "team",
                    }])
                } else {
                    json!([])
                };
                Ok(MockHttpResponse::json(200, json!({"result": "ok", "groups": groups})))
            }
            ("GET", ["api", "v3", "groups"]) => Ok(MockHttpResponse::json(
                200,
                json!({"result": "ok", "groups": [{"id": GROUP_ID, "name": "Mock Team"}]}),
            )),
            ("GET", ["api", "v5", "files", file_id, "metadata"]) => {
                let id = file_id.parse::<i64>().map_err(|_| format!("bad metadata file_id {file_id}"))?;
                let node = st.nodes.get(&id).ok_or_else(|| format!("unknown file {id}"))?;
                let hide = !node.is_folder && st.empty_checksum_names.contains(&node.name);
                Ok(MockHttpResponse::json(
                    200,
                    json!({"result": "ok", "fileinfo": node.metadata_json(hide)}),
                ))
            }
            ("GET", ["api", "v5", "groups", group, "files"]) => {
                let gid = group.parse::<i64>().map_err(|_| format!("bad group {group}"))?;
                let parent = req
                    .query("parentid")
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| "missing parentid".to_owned())?;
                let offset = req.query("offset").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                let files: Vec<Value> = if offset == 0 {
                    st.nodes
                        .values()
                        .filter(|n| n.group_id == gid && n.parent_id == parent)
                        .map(|n| {
                            let hide = !n.is_folder && st.empty_checksum_names.contains(&n.name);
                            n.listing_json(hide)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(MockHttpResponse::json(
                    200,
                    json!({"result": "ok", "files": files, "next_offset": -1}),
                ))
            }
            ("GET", ["api", "v5", "groups", group, "files", file_id, "download"]) => {
                let gid = group.parse::<i64>().map_err(|_| format!("bad group {group}"))?;
                let id = file_id.parse::<i64>().map_err(|_| format!("bad file_id {file_id}"))?;
                let node = st.nodes.get(&id).ok_or_else(|| format!("unknown file {id}"))?;
                if node.is_folder || node.group_id != gid {
                    return Ok(MockHttpResponse::json(400, json!({"result": "InvalidArgument", "msg": "bad download target"})));
                }
                Ok(MockHttpResponse::json(
                    200,
                    json!({
                        "result": "ok",
                        "url": format!("http://{}/blob/{id}", st.addr),
                        "fver": node.fver,
                        "fsize": node.content.len() as i64,
                    }),
                ))
            }
            ("GET", ["blob", file_id]) => {
                let id = file_id.parse::<i64>().map_err(|_| format!("bad blob id {file_id}"))?;
                let node = st.nodes.get(&id).ok_or_else(|| format!("unknown blob {id}"))?.clone();
                st.blob_downloads.push(id);
                Ok(MockHttpResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/octet-stream".into())],
                    body: node.content,
                })
            }
            ("PUT", ["api", "v5", "files", "upload", "create_update"]) => {
                let body: Value = serde_json::from_slice(&req.body)
                    .map_err(|e| format!("create_update invalid json: {e}"))?;
                st.create_update_bodies.push(body.clone());
                let str_field = |k: &str| -> std::result::Result<String, String> {
                    body.get(k)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| format!("missing string field {k}"))
                };
                let int_field = |k: &str| -> std::result::Result<i64, String> {
                    str_field(k)?.parse::<i64>().map_err(|_| format!("non-int {k}"))
                };
                let group_id = int_field("group_id")?;
                let parent_id = int_field("parent_id")?;
                let name = str_field("name")?;
                let size = usize::try_from(int_field("size")?).map_err(|_| "negative size".to_owned())?;
                let sha1 = str_field("sha1")?;
                let sha256 = str_field("sha256")?;
                if sha1.len() != 40
                    || !sha1.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(format!("invalid new content sha1: {sha1:?}"));
                }
                if sha256.len() != 64
                    || !sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(format!("invalid new content sha256: {sha256:?}"));
                }
                let existing = st
                    .nodes
                    .values()
                    .find(|n| !n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name)
                    .cloned();
                let existing_id = match (&existing, body.get("file_id")) {
                    (Some(file), Some(_)) => {
                        let file_id = int_field("file_id")?;
                        let fileid = int_field("fileid")?;
                        let file_version = int_field("file_version")?;
                        let fver = int_field("fver")?;
                        if file_id != file.id || fileid != file.id || file_version != file.fver || fver != file.fver {
                            return Err("update target id/version mismatch".into());
                        }
                        match body.get("file_sha1").and_then(Value::as_str) {
                            Some(prior_sha1) => {
                                if !prior_sha1.eq_ignore_ascii_case(&file.sha1()) {
                                    return Err(format!("prior file_sha1 mismatch: {prior_sha1}"));
                                }
                            }
                            None => match st.checksumless_mode {
                                ChecksumlessCreateUpdateMode::StrictDenied => {
                                    st.strict_400_create_update_rejections += 1;
                                    return Ok(MockHttpResponse::json(
                                        400,
                                        json!({
                                            "result": "invalidParam",
                                            "msg": "strict mock requires prior file_sha1 on update",
                                        }),
                                    ));
                                }
                                ChecksumlessCreateUpdateMode::SyntheticCapableMockOnly => {
                                    if !st.empty_checksum_names.contains(&name) {
                                        return Err("synthetic capable mock only permits omitted file_sha1 when prior checksum was hidden".into());
                                    }
                                }
                            },
                        }
                        Some(file.id)
                    }
                    (Some(_), None) => return Err("collision with existing file without file_id".into()),
                    (None, Some(_)) => return Err("update for missing file".into()),
                    (None, None) => None,
                };
                st.next_token += 1;
                let token = format!("tok{}", st.next_token);
                let etag = format!("etag-{token}");
                let url = format!("http://{}/upload/{token}", st.addr);
                st.pending_uploads.insert(
                    token.clone(),
                    PendingMockUpload {
                        token,
                        group_id,
                        parent_id,
                        name,
                        size,
                        sha1,
                        sha256,
                        existing_id,
                        etag,
                        uploaded: None,
                    },
                );
                Ok(MockHttpResponse::json(
                    200,
                    json!({
                        "result": "ok",
                        "method": "PUT",
                        "url": url,
                        "store": "ks3",
                        "request": {"headers": {}},
                        "response": {
                            "expect_code": [200],
                            "args_etag": "header.ETag",
                            "args_key": "header.x-obs-save-key",
                        },
                    }),
                ))
            }
            ("PUT", ["upload", token]) => {
                st.upload_put_count += 1;
                let pending = st
                    .pending_uploads
                    .get(*token)
                    .cloned()
                    .ok_or_else(|| format!("unknown upload token {token}"))?;
                if pending.uploaded.is_some() {
                    return Err("upload token reused".into());
                }
                if req.body.len() != pending.size {
                    return Err("uploaded body length differs from ticket".into());
                }
                let got_sha1 = ::hex::encode(protocol_digest::Sha1::digest(&req.body));
                let got_sha256 = ::hex::encode(protocol_digest::Sha256::digest(&req.body));
                if got_sha1 != pending.sha1 || got_sha256 != pending.sha256 {
                    return Err("uploaded body digest differs from ticket".into());
                }
                st.pending_uploads
                    .get_mut(*token)
                    .expect("pending upload present")
                    .uploaded = Some(req.body.clone());
                Ok(MockHttpResponse::json(
                    200,
                    json!({"newfilename": pending.sha1, "sha1": pending.sha1, "md5": pending.etag}),
                )
                .with_header("ETag", format!("\"{}\"", pending.etag))
                .with_header("x-obs-save-key", pending.sha1))
            }
            ("POST", ["api", "v5", "files", "file"]) => {
                st.commit_count += 1;
                let body: Value = serde_json::from_slice(&req.body)
                    .map_err(|e| format!("commit invalid json: {e}"))?;
                let etag = body.get("etag").and_then(Value::as_str).ok_or("missing etag")?;
                let group_id = body.get("groupid").and_then(Value::as_i64).ok_or("missing groupid")?;
                let parent_id = body.get("parentid").and_then(Value::as_i64).ok_or("missing parentid")?;
                let name = body.get("name").and_then(Value::as_str).ok_or("missing name")?;
                let sha1 = body.get("sha1").and_then(Value::as_str).ok_or("missing sha1")?;
                let size = body.get("size").and_then(Value::as_i64).ok_or("missing size")?;
                let pending = st
                    .pending_uploads
                    .values()
                    .find(|p| p.etag == etag && p.uploaded.is_some())
                    .cloned()
                    .ok_or_else(|| format!("commit etag {etag:?} has no completed upload"))?;
                if (group_id, parent_id, name, sha1, size as usize)
                    != (pending.group_id, pending.parent_id, pending.name.as_str(), pending.sha1.as_str(), pending.size)
                {
                    return Err("commit target differs from ticket".into());
                }
                let bytes = pending.uploaded.clone().ok_or("missing uploaded bytes")?;
                let existing = st
                    .nodes
                    .values()
                    .find(|n| !n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name)
                    .cloned();
                let (id, fver, updated) = match (&existing, pending.existing_id) {
                    (Some(file), Some(expected)) if file.id == expected => (file.id, file.fver + 1, true),
                    (None, None) => {
                        let id = st.next_id;
                        st.next_id += 1;
                        (id, 1, false)
                    }
                    _ => return Err("commit target existence mismatch".into()),
                };
                st.clock += 1;
                let mtime = st.clock;
                if updated {
                    let node = st.nodes.get_mut(&id).expect("existing node");
                    node.content = bytes;
                    node.fver = fver;
                    node.mtime = mtime;
                } else {
                    st.nodes.insert(
                        id,
                        MockNode {
                            id,
                            group_id,
                            parent_id,
                            name: name.to_owned(),
                            is_folder: false,
                            content: bytes,
                            fver: 1,
                            ctime: mtime,
                            mtime,
                        },
                    );
                }
                st.pending_uploads.remove(&pending.token);
                let hide = st.empty_checksum_names.contains(name);
                let info = st.nodes.get(&id).expect("committed node").metadata_json(hide);
                Ok(MockHttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
            }
            _ => Err(format!("unexpected loopback endpoint {} {}", req.method, req.path)),
        })();

        match outcome {
            Ok(resp) => resp,
            Err(msg) => {
                st.protocol_errors.push(format!("{} {}: {}", req.method, req.path, msg));
                MockHttpResponse::json(400, json!({"result": "InvalidArgument", "msg": msg}))
            }
        }
    }

    struct LoopbackWpsServer {
        addr: SocketAddr,
        fixture_listener: TcpListener,
        state: Arc<Mutex<MockWpsState>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl LoopbackWpsServer {
        fn start(expected_kso: &str, checksumless_mode: ChecksumlessCreateUpdateMode) -> Result<Self> {
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let fixture_listener = listener.try_clone()?;
            let mut nodes = BTreeMap::new();
            nodes.insert(
                ROOT_ID,
                MockNode {
                    id: ROOT_ID,
                    group_id: GROUP_ID,
                    parent_id: 0,
                    name: "Root".into(),
                    is_folder: true,
                    content: Vec::new(),
                    fver: 1,
                    ctime: 1_700_000_000,
                    mtime: 1_700_000_000,
                },
            );
            nodes.insert(
                OTHER_ROOT_ID,
                MockNode {
                    id: OTHER_ROOT_ID,
                    group_id: GROUP_ID,
                    parent_id: 0,
                    name: "OtherRoot".into(),
                    is_folder: true,
                    content: Vec::new(),
                    fver: 1,
                    ctime: 1_700_000_000,
                    mtime: 1_700_000_000,
                },
            );
            let state = Arc::new(Mutex::new(MockWpsState {
                addr,
                userid: OWNER_USER_ID,
                companyid: OWNER_COMPANY_ID,
                expected_kso: expected_kso.to_owned(),
                reject_islogin_401: false,
                nodes,
                next_id: 300,
                clock: 1_700_000_010,
                next_token: 0,
                empty_checksum_names: BTreeSet::new(),
                checksumless_mode,
                pending_uploads: BTreeMap::new(),
                requests: Vec::new(),
                create_update_bodies: Vec::new(),
                strict_400_create_update_rejections: 0,
                upload_put_count: 0,
                commit_count: 0,
                blob_downloads: Vec::new(),
                protocol_errors: Vec::new(),
            }));
            let stop = Arc::new(AtomicBool::new(false));
            let st_clone = state.clone();
            let stop_clone = stop.clone();
            let thread = std::thread::spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            if let Ok(Some(req)) = read_http_req(&mut stream) {
                                let resp = handle_loopback_wps(&st_clone, &req);
                                let _ = write_http_resp(&mut stream, &resp);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(Self {
                addr,
                fixture_listener,
                state,
                stop,
                thread: Some(thread),
            })
        }

        fn origin(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn seed_file(&self, id: i64, name: &str, content: &[u8], hide_checksum: bool) -> MockNode {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.clock += 1;
            let mtime = st.clock;
            let node = MockNode {
                id,
                group_id: GROUP_ID,
                parent_id: ROOT_ID,
                name: name.to_owned(),
                is_folder: false,
                content: content.to_vec(),
                fver: 1,
                ctime: mtime,
                mtime,
            };
            st.nodes.insert(id, node.clone());
            if hide_checksum {
                st.empty_checksum_names.insert(name.to_owned());
            }
            node
        }
    }

    impl Drop for LoopbackWpsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    #[derive(serde::Serialize)]
    struct WirePolicyRequest {
        endpoint: [u8; 32],
        id: [u8; 16],
        command: PolicyEditCommand,
    }

    #[derive(serde::Deserialize)]
    struct WirePolicyReply {
        endpoint: [u8; 32],
        id: [u8; 16],
        result: PolicyResult,
    }

    enum PipeCallOutcome {
        Unavailable,
        Reply(PolicyResult),
        RejectedOrClosed,
    }

    fn call_op11_pipe_once(
        pipe_endpoint: [u8; 32],
        wire_endpoint: [u8; 32],
        command: PolicyEditCommand,
    ) -> Result<PipeCallOutcome> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe_name = format!(
            r"\\.\pipe\CloudSync!OwnerControlV1!{}",
            blake3::Hash::from_bytes(pipe_endpoint).to_hex()
        );
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| anyhow!("random id unavailable"))?;
        let raw = serde_json::to_vec(&WirePolicyRequest {
            endpoint: wire_endpoint,
            id,
            command,
        })?;
        let frame = cloudsync_engine::desktop_ipc_frame::encode_request(cloudsync_engine::desktop_ipc_frame::OP_OWNER_POLICY_EDIT, &raw)?;
        let runtime = cloudsync_transfer_io::runtime()?;
        let outcome = cloudsync_transfer_io::wait_on(runtime, async move {
            let mut pipe = match ClientOptions::new().open(&pipe_name) {
                Ok(p) => p,
                Err(_) => return PipeCallOutcome::Unavailable,
            };
            if tokio::time::timeout(Duration::from_secs(5), pipe.write_all(&frame))
                .await
                .is_err()
            {
                return PipeCallOutcome::RejectedOrClosed;
            }
            let mut head = [0u8; cloudsync_engine::desktop_ipc_frame::HEADER_LEN];
            if !matches!(
                tokio::time::timeout(Duration::from_secs(10), pipe.read_exact(&mut head)).await,
                Ok(Ok(_))
            ) {
                return PipeCallOutcome::RejectedOrClosed;
            }
            let Ok(head) = cloudsync_engine::desktop_ipc_frame::decode_response_header(&head) else {
                return PipeCallOutcome::RejectedOrClosed;
            };
            if head.status != cloudsync_engine::desktop_ipc_frame::STATUS_OK
                || head.op != cloudsync_engine::desktop_ipc_frame::OP_OWNER_POLICY_EDIT
                || head.payload_len == 0
                || head.payload_len > 1024 * 1024
            {
                return PipeCallOutcome::RejectedOrClosed;
            }
            let mut payload = vec![0u8; head.payload_len];
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), pipe.read_exact(&mut payload)).await,
                Ok(Ok(_))
            ) {
                return PipeCallOutcome::RejectedOrClosed;
            }
            match serde_json::from_slice::<WirePolicyReply>(&payload) {
                Ok(reply) if reply.endpoint == wire_endpoint && reply.id == id => {
                    PipeCallOutcome::Reply(reply.result)
                }
                _ => PipeCallOutcome::RejectedOrClosed,
            }
        });
        Ok(outcome)
    }

    fn call_op11_live(endpoint: [u8; 32], command: PolicyEditCommand) -> Result<PolicyResult> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match call_op11_pipe_once(endpoint, endpoint, command.clone())? {
                PipeCallOutcome::Reply(result) => return Ok(result),
                PipeCallOutcome::Unavailable if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                PipeCallOutcome::Unavailable => bail!("live OP11 owner pipe did not become available"),
                PipeCallOutcome::RejectedOrClosed => bail!("live OP11 owner pipe closed unexpectedly"),
            }
        }
    }

    fn registered_wps_config(origin: &str, folders: &str, kso: &str, seed: ExternalHashCompatibility) -> Config {
        Config {
            processor_family: ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: Some(seed),
            backend: "wps".into(),
            options: BTreeMap::from([
                ("drive_base".into(), origin.to_owned()),
                ("account_base".into(), origin.to_owned()),
                ("plus_base".into(), origin.to_owned()),
                ("scope".into(), "folders".into()),
                ("folders".into(), folders.to_owned()),
                ("cloud_files".into(), "false".into()),
                ("delete_remote".into(), "false".into()),
                ("delete_local".into(), "false".into()),
                (
                    "cookie".into(),
                    format!("wps_sid=test; kso_sid={kso}; exp=600; nexp=600"),
                ),
            ]),
            credentials: BTreeMap::new(),
        }
    }

    fn cmd(gen: u64, rev: u64, split: u64, edit: PolicyEditWire) -> PolicyEditCommand {
        PolicyEditCommand {
            expected_control_generation: gen,
            expected_revision: rev,
            expected_split_revision: split,
            target: None,
            edit,
        }
    }

    #[test]
    fn out17a_live_owner_op11_toggle_cas_guards_restart_and_zero_extra_file_http() -> Result<()> {
        let server = LoopbackWpsServer::start(OWNER_KSO, ChecksumlessCreateUpdateMode::StrictDenied)?;
        let seeded_nodes = [
            server.seed_file(251, "alpha.txt", b"out17a-alpha-content", false),
            server.seed_file(252, "beta.txt", b"out17a-beta-content", false),
            server.seed_file(253, "gamma.txt", b"out17a-gamma-content", false),
        ];

        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let root = base.join("workspace");
        let state = base.join("state");
        let storage_path = base.join("storage.json");
        fs::create_dir_all(root.join("Root"))?;
        fs::create_dir_all(&state)?;
        for node in &seeded_nodes {
            fs::write(root.join("Root").join(&node.name), &node.content)?;
        }

        let config = registered_wps_config(
            &server.origin(),
            &format!("{GROUP_ID}:{ROOT_ID}"),
            OWNER_KSO,
            ExternalHashCompatibility::Off,
        );
        let original_storage_bytes = serde_json::to_vec_pretty(&config)?;
        fs::write(&storage_path, &original_storage_bytes)?;

        let registry = Registry::owned_fixture(&temp)?;
        let seeded_for_worker = seeded_nodes.clone();
        let root_w1 = root.clone();
        let state_w1 = state.clone();
        let storage_w1 = storage_path.clone();
        let config_w1 = config.clone();
        let registry_w1 = registry.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<[u8; 32]>>(1);

        // Launch the REAL live WpsSync::run() worker hosting OwnerControlQueue (OP11) on its own thread
        // (WpsSync stays thread-affine, matching production single-owner thread lifetime).
        let worker = std::thread::spawn(move || -> Result<()> {
            let setup = (|| -> Result<(WpsSync, [u8; 32])> {
                let route = RegisteredWorkspaceRoute::preflight_in(
                    registry_w1,
                    "wps-out17a-live",
                    &root_w1,
                    &state_w1,
                    "wps",
                    false,
                    ProcessorFamily::CloudSync,
                    &config_w1,
                    true,
                )?;
                let mut sync = WpsSync::open_registered(
                    &root_w1,
                    &state_w1,
                    &config_w1,
                    Some(&storage_w1),
                    route,
                    false,
                    cloudsync_engine::pause_hydration::Policy::Allow,
                )?;
                sync.set_storage_config_path(storage_w1.clone());
                ensure!(
                    sync.owner_policy_storage.as_deref() == Some(storage_w1.as_path()),
                    "registered live owner missing owner_policy_storage"
                );
                // Verify persisted root selection witness in wps-sync.db matches bound account & selected root.
                let persisted_binding: String =
                    sync.db.query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0))?;
                ensure!(
                    qualify_checksum_scope(
                        OWNER_USER_ID,
                        OWNER_COMPANY_ID,
                        &sync.options.scope,
                        &sync.roots,
                        &persisted_binding,
                    )? == persisted_binding,
                    "persisted root selection witness mismatch"
                );
                // Seed matching baseline rows for the 3 already-synced files so ordinary sync ticks perform
                // only folder listing and zero per-file metadata/download/upload HTTP calls.
                for node in &seeded_for_worker {
                    let rel = format!("Root/{}", node.name);
                    let local_entry = sync.w.inspect(&rel, None, true)?;
                    let remote_file = WpsFile {
                        id: node.id,
                        groupid: node.group_id,
                        parentid: node.parent_id,
                        fname: node.name.clone(),
                        fsize: node.content.len() as i64,
                        ftype: "file".into(),
                        ctime: node.ctime,
                        mtime: node.mtime,
                        fver: node.fver,
                        fsha: node.sha1(),
                        deleted: false,
                    };
                    let mut base_row = Baseline::from_parts(&local_entry, &remote_file, node.parent_id);
                    base_row.stored_codec = Some("plain".into());
                    sync.save_baseline(&rel, &base_row)?;
                    sync.baseline.insert(rel, base_row);
                }
                let endpoint = sync
                    .processor_family
                    .owner_control_host(&sync.w, &sync.family_config, "wps", false)?
                    .endpoint()
                    .with_role(OwnerControlRole::OrdinaryPolicy)
                    .bytes();
                Ok((sync, endpoint))
            })();
            let (mut sync, endpoint) = match setup {
                Ok(pair) => {
                    let _ = ready_tx.send(Ok(pair.1));
                    pair
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return Ok(());
                }
            };
            let _ = endpoint;
            sync.run(Duration::from_secs(60))
        });
        let endpoint = ready_rx
            .recv_timeout(Duration::from_secs(15))
            .context("live worker 1 startup timed out")??;

        // Wait until first sync cycle completes and live OP11 pipe is accepting requests.
        let islogin_before_obs = {
            let st = server.state.lock().unwrap();
            st.requests.iter().filter(|r| r.path == "/api/v3/islogin").count()
        };
        let obs = call_op11_live(endpoint, cmd(1, 1, 1, PolicyEditWire::ObserveChecksumCompatibility))?;
        let PolicyResult::ChecksumCompatibilityObserved { snapshot } = obs else {
            bail!("expected ChecksumCompatibilityObserved, got {obs:?}");
        };
        assert_eq!(snapshot["expected_control_generation"], json!(1));
        assert_eq!(snapshot["expected_revision"], json!(1));
        assert_eq!(snapshot["expected_split_revision"], json!(1));
        assert_eq!(snapshot["split_checksum_compatibility"], json!("off"));
        assert_eq!(snapshot["split_checksum_compatibility_editable"], json!(true));
        assert_eq!(snapshot["split_checksum_preference_only"], json!(true));
        {
            let st = server.state.lock().unwrap();
            let islogin_reqs: Vec<&RecordedHttpReq> = st
                .requests
                .iter()
                .filter(|r| r.path == "/api/v3/islogin")
                .collect();
            assert_eq!(
                islogin_reqs.len(),
                islogin_before_obs + 1,
                "OP11 observe must perform exactly one strict bound-account GET /api/v3/islogin"
            );
            let last_islogin = islogin_reqs.last().expect("islogin request");
            assert_eq!(last_islogin.method, "GET");
            assert!(
                last_islogin
                    .cookie
                    .as_deref()
                    .is_some_and(|c| c.contains("kso_sid=fixture-owner")),
                "OP11 account observation must send the bound workspace cookie"
            );
        }

        // Toggle On (RcloneSha1OpenListSha256) via real OP11 named pipe and verify shared CAS state.
        let set_on = call_op11_live(
            endpoint,
            cmd(
                1,
                1,
                1,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::RcloneSha1OpenListSha256,
                },
            ),
        )?;
        let PolicyResult::Applied { snapshot } = set_on else {
            bail!("expected Applied on toggle On, got {set_on:?}");
        };
        assert_eq!(snapshot["expected_control_generation"], json!(2));
        assert_eq!(snapshot["expected_revision"], json!(1));
        assert_eq!(snapshot["expected_split_revision"], json!(2));
        assert_eq!(
            snapshot["split_checksum_compatibility"],
            json!("rclone_sha1_open_list_sha256")
        );
        assert_eq!(snapshot["split_checksum_preference_only"], json!(true));
        {
            let (policy, split) = cloudsync_engine::workspace_policy_state::load_pair(&state)?;
            let policy = policy.context("persisted policy missing after OP11 On")?;
            let split = split.context("persisted split missing after OP11 On")?;
            assert_eq!(policy.control_generation, 2);
            assert_eq!(split.revision(), 2);
            assert_eq!(
                split.checksum_compatibility(),
                ExternalHashCompatibility::RcloneSha1OpenListSha256
            );
            assert!(!policy.policy.default_effective().pack);
            assert!(!policy.policy.default_effective().self_preview);
            assert_eq!(split.default_setting(), SplitSettingV2::Off);
        }

        // Toggle Off via OP11 -> generation 3, split_revision 3.
        let set_off = call_op11_live(
            endpoint,
            cmd(
                2,
                1,
                2,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
        )?;
        let PolicyResult::Applied { snapshot } = set_off else {
            bail!("expected Applied on toggle Off, got {set_off:?}");
        };
        assert_eq!(snapshot["expected_control_generation"], json!(3));
        assert_eq!(snapshot["expected_split_revision"], json!(3));
        assert_eq!(snapshot["split_checksum_compatibility"], json!("off"));

        // Toggle On to RcloneMd5OpenListSha256 -> generation 4, split_revision 4 (for restart persistence check).
        let set_md5 = call_op11_live(
            endpoint,
            cmd(
                3,
                1,
                3,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::RcloneMd5OpenListSha256,
                },
            ),
        )?;
        let PolicyResult::Applied { snapshot } = set_md5 else {
            bail!("expected Applied on toggle RcloneMd5OpenListSha256, got {set_md5:?}");
        };
        assert_eq!(snapshot["expected_control_generation"], json!(4));
        assert_eq!(snapshot["expected_split_revision"], json!(4));
        assert_eq!(
            snapshot["split_checksum_compatibility"],
            json!("rclone_md5_open_list_sha256")
        );

        // Trigger a real ordinary sync tick on the live worker and assert ZERO extra per-file HTTP requests
        // and ZERO /api/v3/islogin requests on ordinary sync ticks.
        let reqs_before_tick = server.state.lock().unwrap().requests.len();
        let list_count_before = server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|r| r.method == "GET" && r.path == format!("/api/v5/groups/{GROUP_ID}/files"))
            .count();
        fs::write(state.join("sync.request"), b"ordinary-tick")?;
        let tick_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let list_count_now = server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| r.method == "GET" && r.path == format!("/api/v5/groups/{GROUP_ID}/files"))
                .count();
            if list_count_now > list_count_before && !state.join("sync.request").exists() {
                break;
            }
            ensure!(Instant::now() < tick_deadline, "ordinary sync tick did not complete");
            std::thread::sleep(Duration::from_millis(25));
        }
        // Let the tick settle into idle for one boundary interval.
        std::thread::sleep(Duration::from_millis(300));
        {
            let st = server.state.lock().unwrap();
            let tick_reqs = &st.requests[reqs_before_tick..];
            assert!(
                tick_reqs.iter().any(|r| {
                    r.method == "GET"
                        && r.path == format!("/api/v5/groups/{GROUP_ID}/files")
                        && r.query.iter().any(|(k, v)| k == "parentid" && v == &ROOT_ID.to_string())
                }),
                "ordinary sync tick must perform folder listing for selected root"
            );
            assert!(
                !tick_reqs.iter().any(|r| r.path == "/api/v3/islogin"),
                "ordinary sync tick must not invoke OP11 account GET: {tick_reqs:?}"
            );
            assert!(
                !tick_reqs.iter().any(|r| r.path.contains("/metadata")
                    || r.path.contains("/download")
                    || r.path.starts_with("/blob/")
                    || r.path.contains("/create_update")
                    || r.path.starts_with("/upload/")
                    || r.path == "/api/v5/files/file"),
                "ordinary sync tick must make ZERO per-file HTTP requests: {tick_reqs:?}"
            );
        }

        // Reject stale generations and stale split revisions.
        for stale in [
            cmd(
                1,
                1,
                1,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
            cmd(
                4,
                1,
                3,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
            cmd(4, 1, 4, PolicyEditWire::ObserveChecksumCompatibility),
        ] {
            let expected_held = stale.expected_control_generation != 4 || stale.expected_split_revision != 4;
            let reply = call_op11_live(endpoint, stale)?;
            if expected_held {
                assert!(
                    matches!(reply, PolicyResult::HeldBeforeAttempt),
                    "stale generation/split revision must HOLD, got {reply:?}"
                );
            } else {
                assert!(matches!(reply, PolicyResult::ChecksumCompatibilityObserved { .. }));
            }
        }

        // Reject non-checksum OP11 actions on WPS (packing/history/recycle/init stay held).
        for unsupported in [
            cmd(0, 0, 0, PolicyEditWire::InitializeOwnerPolicy),
            cmd(4, 1, 4, PolicyEditWire::History { request: HistoryEditWire::Observe }),
            cmd(4, 1, 4, PolicyEditWire::Recycle { request: RecycleEditWire::Observe }),
        ] {
            let reply = call_op11_live(endpoint, unsupported)?;
            assert!(
                matches!(reply, PolicyResult::HeldBeforeAttempt),
                "unsupported OP11 action must HOLD on WPS, got {reply:?}"
            );
        }

        // Reject foreign endpoint correlation on the live OP11 pipe.
        let mut foreign_endpoint = endpoint;
        foreign_endpoint[0] ^= 0xff;
        let foreign_call = call_op11_pipe_once(
            endpoint,
            foreign_endpoint,
            cmd(4, 1, 4, PolicyEditWire::ObserveChecksumCompatibility),
        )?;
        assert!(
            matches!(foreign_call, PipeCallOutcome::RejectedOrClosed),
            "foreign endpoint correlation must be rejected by OP11 pipe listener"
        );

        // Reject foreign/expired cookie (HTTP 401 on bound GET /api/v3/islogin).
        server.state.lock().unwrap().reject_islogin_401 = true;
        let bad_cookie = call_op11_live(
            endpoint,
            cmd(
                4,
                1,
                4,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
        )?;
        assert!(
            matches!(bad_cookie, PolicyResult::HeldBeforeAttempt),
            "rejected/foreign cookie must HOLD before mutation, got {bad_cookie:?}"
        );
        server.state.lock().unwrap().reject_islogin_401 = false;

        // Reject scope switch in storage.json BEFORE any network /api/v3/islogin call (config seal fence).
        let switched_config = registered_wps_config(
            &server.origin(),
            &format!("{GROUP_ID}:{OTHER_ROOT_ID}"),
            OWNER_KSO,
            ExternalHashCompatibility::Off,
        );
        fs::write(&storage_path, serde_json::to_vec_pretty(&switched_config)?)?;
        let islogin_before_scope_switch = server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|r| r.path == "/api/v3/islogin")
            .count();
        let scope_switch_reply = call_op11_live(
            endpoint,
            cmd(
                4,
                1,
                4,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
        )?;
        assert!(
            matches!(scope_switch_reply, PolicyResult::HeldBeforeAttempt),
            "scope switch in storage.json must HOLD, got {scope_switch_reply:?}"
        );
        assert_eq!(
            server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| r.path == "/api/v3/islogin")
                .count(),
            islogin_before_scope_switch,
            "config seal must reject scope switch before issuing any /api/v3/islogin GET"
        );
        // Restore exact admitted storage.json bytes before testing foreign account owner latch.
        fs::write(&storage_path, &original_storage_bytes)?;

        // Foreign account owner on /api/v3/islogin must HOLD and latch sync_account_unverified.
        server.state.lock().unwrap().userid = FOREIGN_USER_ID;
        let foreign_owner = call_op11_live(
            endpoint,
            cmd(
                4,
                1,
                4,
                PolicyEditWire::SetChecksumCompatibility {
                    requested: ExternalHashCompatibility::Off,
                },
            ),
        )?;
        assert!(
            matches!(foreign_owner, PolicyResult::HeldBeforeAttempt),
            "foreign account userid must HOLD, got {foreign_owner:?}"
        );
        // Even after restoring OWNER_USER_ID, latched unverified session refuses further OP11 calls.
        server.state.lock().unwrap().userid = OWNER_USER_ID;
        let latched = call_op11_live(endpoint, cmd(4, 1, 4, PolicyEditWire::ObserveChecksumCompatibility))?;
        assert!(
            matches!(latched, PolicyResult::HeldBeforeAttempt),
            "latched unverified session must remain held until clean reopen, got {latched:?}"
        );

        // Stop live worker #1 cleanly.
        fs::write(state.join("stop.request"), b"stop")?;
        worker
            .join()
            .expect("live worker thread 1 panicked")
            .context("live worker 1 exited with error")?;

        // Reopening with switched scope (100:201) must be refused by persisted WPS binding witness.
        let switched_route = RegisteredWorkspaceRoute::preflight_in(
            registry.clone(),
            "wps-out17a-live",
            &root,
            &state,
            "wps",
            false,
            ProcessorFamily::CloudSync,
            &switched_config,
            false,
        )?;
        assert!(
            WpsSync::open_registered(
                &root,
                &state,
                &switched_config,
                Some(&storage_path),
                switched_route,
                false,
                cloudsync_engine::pause_hydration::Policy::Allow,
            )
            .is_err(),
            "switched folder scope must be rejected by persisted WPS binding witness on reopen"
        );

        // Restart & reopen preserves exact bound preference (gen=4, split=4, RcloneMd5OpenListSha256)
        // WITHOUT enabling unsupported packing readiness.
        let root_w2 = root.clone();
        let state_w2 = state.clone();
        let storage_w2 = storage_path.clone();
        let config_w2 = config.clone();
        let registry_w2 = registry.clone();
        let (ready2_tx, ready2_rx) = std::sync::mpsc::sync_channel::<Result<[u8; 32]>>(1);
        let worker2 = std::thread::spawn(move || -> Result<()> {
            let setup = (|| -> Result<(WpsSync, [u8; 32])> {
                let reopen_route = RegisteredWorkspaceRoute::preflight_in(
                    registry_w2,
                    "wps-out17a-live",
                    &root_w2,
                    &state_w2,
                    "wps",
                    false,
                    ProcessorFamily::CloudSync,
                    &config_w2,
                    false,
                )?;
                let mut reopened = WpsSync::open_registered(
                    &root_w2,
                    &state_w2,
                    &config_w2,
                    Some(&storage_w2),
                    reopen_route,
                    false,
                    cloudsync_engine::pause_hydration::Policy::Allow,
                )?;
                reopened.set_storage_config_path(storage_w2);
                let reopened_endpoint = reopened
                    .processor_family
                    .owner_control_host(&reopened.w, &reopened.family_config, "wps", false)?
                    .endpoint()
                    .with_role(OwnerControlRole::OrdinaryPolicy)
                    .bytes();
                Ok((reopened, reopened_endpoint))
            })();
            let (mut reopened, reopened_endpoint) = match setup {
                Ok(pair) => {
                    let _ = ready2_tx.send(Ok(pair.1));
                    pair
                }
                Err(err) => {
                    let _ = ready2_tx.send(Err(err));
                    return Ok(());
                }
            };
            let _ = reopened_endpoint;
            reopened.run(Duration::from_secs(60))
        });
        let reopened_endpoint = ready2_rx
            .recv_timeout(Duration::from_secs(15))
            .context("live worker 2 startup timed out")??;
        assert_eq!(reopened_endpoint, endpoint);
        let after_restart = call_op11_live(
            reopened_endpoint,
            cmd(4, 1, 4, PolicyEditWire::ObserveChecksumCompatibility),
        )?;
        let PolicyResult::ChecksumCompatibilityObserved { snapshot } = after_restart else {
            bail!("expected ChecksumCompatibilityObserved after restart, got {after_restart:?}");
        };
        assert_eq!(snapshot["expected_control_generation"], json!(4));
        assert_eq!(snapshot["expected_revision"], json!(1));
        assert_eq!(snapshot["expected_split_revision"], json!(4));
        assert_eq!(
            snapshot["split_checksum_compatibility"],
            json!("rclone_md5_open_list_sha256")
        );
        assert_eq!(snapshot["split_checksum_compatibility_editable"], json!(true));
        assert_eq!(snapshot["split_checksum_preference_only"], json!(true));

        // Verify persisted state.db preserves preference without enabling unsupported packing readiness.
        let (policy, split) = cloudsync_engine::workspace_policy_state::load_pair(&state)?;
        let policy = policy.context("reopened policy absent")?;
        let split = split.context("reopened split absent")?;
        assert_eq!(policy.control_generation, 4);
        assert_eq!(policy.policy.revision(), 1);
        assert_eq!(split.revision(), 4);
        assert_eq!(
            split.checksum_compatibility(),
            ExternalHashCompatibility::RcloneMd5OpenListSha256
        );
        assert!(!policy.policy.default_effective().pack, "packing must remain disabled");
        assert!(!policy.policy.default_effective().self_preview, "self-preview must remain disabled");
        assert!(!policy.policy.history_enabled(), "history must remain disabled");
        assert_ne!(policy.policy.recycle_enabled(), Some(true), "recycle must remain disabled");
        assert_eq!(split.default_setting(), SplitSettingV2::Off);
        assert!(split.rules().is_empty());
        assert_eq!(wps_recycle_capabilities_v1().restore_status, "unsupported");

        fs::write(state.join("stop.request"), b"stop")?;
        worker2
            .join()
            .expect("live worker thread 2 panicked")
            .context("live worker 2 exited with error")?;

        let errs = server.state.lock().unwrap().protocol_errors.clone();
        assert!(errs.is_empty(), "unexpected mock protocol errors: {errs:?}");
        Ok(())
    }

    #[test]
    fn out17a_op11_refuses_nonregistered_standalone_seed_and_restore_workspaces() -> Result<()> {
        let server = LoopbackWpsServer::start(FIXTURE_KSO, ChecksumlessCreateUpdateMode::StrictDenied)?;

        // 1. Nonregistered workspace is refused outright by WpsSync::open.
        {
            let temp = tempfile::tempdir()?;
            let root = temp.path().join("workspace");
            let state = temp.path().join("state");
            fs::create_dir_all(&root)?;
            cloudsync_base::managed_local_security::create_private(&state)?;
            let config = registered_wps_config(
                &server.origin(),
                &format!("{GROUP_ID}:{ROOT_ID}"),
                FIXTURE_KSO,
                ExternalHashCompatibility::Off,
            );
            assert!(
                WpsSync::open(&root, &state, &config).is_err(),
                "nonregistered WPS workspace must be refused"
            );
        }

        // 2. Standalone / owned loopback fixture never hosts OP11 checksum mailbox.
        {
            let temp = tempfile::tempdir()?;
            fs::create_dir_all(temp.path().join("workspace"))?;
            fs::create_dir_all(temp.path().join("state"))?;
            let family = OwnedWpsFixtureFamily::new(&temp)?;
            let fixture_sync = WpsSync::open_owned_sync_fixture(
                &temp,
                &family,
                &server.fixture_listener,
                OwnedSyncFixture::OrdinaryNoRapid,
            )?;
            assert!(
                fixture_sync.owner_policy_storage.is_none(),
                "owned loopback fixture must not hold owner_policy_storage"
            );
            assert!(
                fixture_sync.start_checksum_policy_owner().is_none(),
                "owned loopback fixture must not start OP11 checksum policy mailbox"
            );
        }

        // 3. Registered workspace without storage_path, with mismatched storage_path, with seed_only_scope,
        //    and opened via original_restore_only must all refuse hosting OP11 checksum policy mailbox.
        {
            let temp = tempfile::tempdir()?;
            let base = temp.path().canonicalize()?;
            let root = base.join("workspace");
            let state = base.join("state");
            let storage_path = base.join("storage.json");
            let other_storage = base.join("other-storage.json");
            fs::create_dir_all(&root)?;
            cloudsync_base::managed_local_security::create_private(&state)?;
            let config = registered_wps_config(
                &server.origin(),
                &format!("{GROUP_ID}:{ROOT_ID}"),
                FIXTURE_KSO,
                ExternalHashCompatibility::Off,
            );
            fs::write(&storage_path, serde_json::to_vec_pretty(&config)?)?;
            fs::write(&other_storage, serde_json::to_vec_pretty(&config)?)?;
            let registry = Registry::owned_fixture(&temp)?;

            // Enroll without storage_path -> no OP11 mailbox.
            let route = RegisteredWorkspaceRoute::preflight_in(
                registry.clone(),
                "wps-out17a-neg",
                &root,
                &state,
                "wps",
                false,
                ProcessorFamily::CloudSync,
                &config,
                true,
            )?;
            let no_storage = WpsSync::open_registered(
                &root,
                &state,
                &config,
                None,
                route,
                false,
                cloudsync_engine::pause_hydration::Policy::Allow,
            )?;
            assert!(no_storage.owner_policy_storage.is_none());
            assert!(no_storage.start_checksum_policy_owner().is_none());
            let persisted_binding: String = no_storage
                .db
                .query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0))?;
            drop(no_storage);

            // Reopen with storage_path: refused before set_storage_config_path, refused on mismatched path,
            // and refused when seed_only_scope is active.
            let route = RegisteredWorkspaceRoute::preflight_in(
                registry.clone(),
                "wps-out17a-neg",
                &root,
                &state,
                "wps",
                false,
                ProcessorFamily::CloudSync,
                &config,
                false,
            )?;
            let mut sync = WpsSync::open_registered(
                &root,
                &state,
                &config,
                Some(&storage_path),
                route,
                false,
                cloudsync_engine::pause_hydration::Policy::Allow,
            )?;
            assert!(
                sync.start_checksum_policy_owner().is_none(),
                "mailbox must stay inactive until exact reloader storage_path matches"
            );
            sync.set_storage_config_path(other_storage);
            assert!(
                sync.start_checksum_policy_owner().is_none(),
                "mismatched storage_path must not start OP11 mailbox"
            );
            sync.set_storage_config_path(storage_path.clone());
            // Seed-only scope fence: even with matching storage_path, seed-only must never host OP11.
            sync.seed_only_scope = Some(SeedOnlyScope::new(
                "seed-sample.txt".into(),
                None,
                None,
                None,
                Vec::new(),
            )?);
            assert!(
                sync.start_checksum_policy_owner().is_none(),
                "seed-only workspace must never start OP11 mailbox"
            );
            drop(sync);

            // Seed an active local recycle intent row so open_registered_existing_original_restore succeeds,
            // and verify original-restore-only workspaces NEVER host the OP11 mailbox.
            {
                let db = Connection::open(state.join("wps-sync.db"))?;
                db.execute_batch(LOCAL_RECYCLE_SHIELD_DDL)?;
                let dummy_base = serde_json::to_string(&Baseline {
                    upload_revision: None,
                    stored_codec: Some("plain".into()),
                    kind: "file".into(),
                    hash: "b".repeat(64),
                    size: 5,
                    local_mtime: 1,
                    local_file_key: "1:3".into(),
                    group_id: GROUP_ID,
                    remote_id: 301,
                    parent_id: ROOT_ID,
                    remote_name: "orig.txt".into(),
                    fver: 1,
                    remote_mtime: 2,
                    remote_size: 5,
                    fsha: "c".repeat(40),
                })?;
                db.execute(
                    "INSERT INTO wps_base(path,data) VALUES(?1,?2)",
                    params!["Root/orig.txt", dummy_base],
                )?;
                db.execute(
                    "INSERT INTO wps_local_recycle_intent_v1 VALUES(?1,?2,?3,?4,301,1,'orig.txt',?5,'1:3','0000000000000001:02020202020202020202020202020202',?6,5,?7,'armed-unknown',NULL)",
                    params!["Root/orig.txt", persisted_binding, GROUP_ID, ROOT_ID, dummy_base, "b".repeat(64), "d".repeat(32)],
                )?;
            }
            let restore_route = RegisteredWorkspaceRoute::preflight_in(
                registry,
                "wps-out17a-neg",
                &root,
                &state,
                "wps",
                false,
                ProcessorFamily::CloudSync,
                &config,
                false,
            )?;
            let restore_sync = WpsSync::open_registered_existing_original_restore(
                &root,
                &state,
                &config,
                restore_route,
            )?;
            assert!(
                restore_sync.owner_policy_storage.is_none(),
                "original-restore-only workspace must not hold owner_policy_storage"
            );
            assert!(
                restore_sync.start_checksum_policy_owner().is_none(),
                "original-restore-only workspace must not start OP11 mailbox"
            );
        }

        let errs = server.state.lock().unwrap().protocol_errors.clone();
        assert!(errs.is_empty(), "unexpected mock protocol errors: {errs:?}");
        Ok(())
    }

    #[test]
    fn out17a_checksumless_create_update_same_content_strict_denied_and_synthetic_capable_audit() -> Result<()> {
        // Explicit contract audit banner: synthetic capable mock is NOT real WPS V5 server proof.
        assert!(SYNTHETIC_CAPABLE_MOCK_DISCLAIMER.contains("does NOT prove real WPS V5 provider contract"));
        eprintln!("OUT-17A CHECKSUMLESS BOUNDARY AUDIT: {SYNTHETIC_CAPABLE_MOCK_DISCLAIMER}");

        let server = LoopbackWpsServer::start(FIXTURE_KSO, ChecksumlessCreateUpdateMode::StrictDenied)?;
        let v1_bytes = b"out17a-checksumless-v1-exact-bytes-0123456789".to_vec();
        let node = server.seed_file(261, "doc.bin", &v1_bytes, true);

        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        let state = temp.path().join("state");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        let family = OwnedWpsFixtureFamily::new(&temp)?;
        let mut sync = WpsSync::open_owned_sync_fixture(
            &temp,
            &family,
            &server.fixture_listener,
            OwnedSyncFixture::OrdinaryNoRapid,
        )?;

        // Initial sync downloads doc.bin whose remote fsha is hidden (empty string).
        sync.sync(false)?;
        let local_doc = root.join("Root").join("doc.bin");
        assert_eq!(fs::read(&local_doc)?, v1_bytes);
        assert_eq!(
            sync.baseline.get("Root/doc.bin").map(|b| (b.remote_id, b.fver, b.fsha.as_str())),
            Some((node.id, 1, ""))
        );

        // -----------------------------------------------------------------------
        // Branch 1: Same-content update against hidden prior fsha under StrictDenied
        // Record a distinct prior local hash in baseline while remote remains at exact fver=1
        // (same remote id/version/size/mtime, hidden fsha=""). The planner sees local-changed &&
        // remote-unchanged -> schedules Action::UpdateFile -> enters prepare_upload ->
        // already_current_upload -> current_version_matches_bytes, proving equality via one
        // bounded same-version readback WITHOUT issuing create_update/PUT/commit.
        // -----------------------------------------------------------------------
        {
            let mut prior_base = sync.baseline.get("Root/doc.bin").cloned().expect("baseline row");
            prior_base.hash = blake3::hash(b"prior-logical-hash-before-identical-convergence")
                .to_hex()
                .to_string();
            sync.save_baseline("Root/doc.bin", &prior_base)?;
            sync.baseline.insert("Root/doc.bin".into(), prior_base);
        }

        let (creates_b, puts_b, commits_b, blobs_b, rej_b) = {
            let st = server.state.lock().unwrap();
            (
                st.create_update_bodies.len(),
                st.upload_put_count,
                st.commit_count,
                st.blob_downloads.len(),
                st.strict_400_create_update_rejections,
            )
        };
        sync.sync(false)?;
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.create_update_bodies.len(), creates_b, "same-content branch must not call create_update");
            assert_eq!(st.upload_put_count, puts_b, "same-content branch must not PUT object bytes");
            assert_eq!(st.commit_count, commits_b, "same-content branch must not commit");
            assert_eq!(st.strict_400_create_update_rejections, rej_b);
            assert_eq!(
                &st.blob_downloads[blobs_b..],
                &[node.id],
                "same-content branch must prove equality via one bounded same-version readback"
            );
            assert_eq!(st.nodes[&node.id].fver, 1);
            assert_eq!(st.nodes[&node.id].content, v1_bytes);
        }

        // -----------------------------------------------------------------------
        // Branch 2A: Differing-size upload with hidden prior file_sha1 under StrictDenied
        // Must send new content sha1/sha256, omit prior file_sha1 (NO guessing/re-hashing old data),
        // receive strict HTTP 400 -> HOLD with ZERO blob downloads, ZERO PUTs, ZERO commits,
        // and NO blind replay/submission.
        // -----------------------------------------------------------------------
        let v2_diff_len = b"out17a-checksumless-v2-different-length-payload-abcdef".to_vec();
        assert_ne!(v2_diff_len.len(), v1_bytes.len());
        fs::write(&local_doc, &v2_diff_len)?;
        let expected_v2_sha1 = ::hex::encode(protocol_digest::Sha1::digest(&v2_diff_len));
        let expected_v2_sha256 = ::hex::encode(protocol_digest::Sha256::digest(&v2_diff_len));

        for attempt in 1..=2 {
            let (creates_b, puts_b, commits_b, blobs_b, rej_b) = {
                let st = server.state.lock().unwrap();
                (
                    st.create_update_bodies.len(),
                    st.upload_put_count,
                    st.commit_count,
                    st.blob_downloads.len(),
                    st.strict_400_create_update_rejections,
                )
            };
            let err = sync
                .sync(false)
                .expect_err("strict denied HTTP 400 without prior file_sha1 must HOLD");
            assert!(
                format!("{err:#}").contains("400")
                    || wps365_sdk::client::upload_ticket_fault_diagnostic(&err).is_some(),
                "expected upload ticket HTTP 400 diagnostic on attempt {attempt}, got: {err:#}"
            );
            let st = server.state.lock().unwrap();
            assert_eq!(st.create_update_bodies.len(), creates_b + 1, "exactly one create_update per pass");
            let req_body = st.create_update_bodies.last().unwrap();
            assert_eq!(req_body["file_id"], json!(node.id.to_string()));
            assert_eq!(req_body["fileid"], json!(node.id.to_string()));
            assert_eq!(req_body["file_version"], json!("1"));
            assert_eq!(req_body["fver"], json!("1"));
            assert_eq!(req_body["sha1"], json!(expected_v2_sha1));
            assert_eq!(req_body["sha256"], json!(expected_v2_sha256));
            assert!(
                req_body.get("file_sha1").is_none(),
                "must NOT guess or fabricate prior file_sha1 when provider hid it: {req_body}"
            );
            assert_eq!(st.strict_400_create_update_rejections, rej_b + 1);
            assert_eq!(
                st.blob_downloads.len(),
                blobs_b,
                "differing-size update must NOT download or re-hash old data to guess prior file_sha1"
            );
            assert_eq!(st.upload_put_count, puts_b, "strict HTTP 400 must NOT submit object PUT");
            assert_eq!(st.commit_count, commits_b, "strict HTTP 400 must NOT commit");
            assert_eq!(st.nodes[&node.id].fver, 1);
            assert_eq!(st.nodes[&node.id].content, v1_bytes);
            drop(st);
            assert_eq!(fs::read(&local_doc)?, v2_diff_len);
            let pending_rows: i64 = sync.db.query_row(
                "SELECT COUNT(*) FROM wps_upload_revision WHERE path='Root/doc.bin' AND confirmed_id IS NULL",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(pending_rows, 0, "KnownUnpublished HTTP 400 must clean untransmitted revision row");
        }

        // -----------------------------------------------------------------------
        // Branch 2B: Same-size differing-bytes upload under StrictDenied
        // Bounded equality check reads old blob ONCE to confirm non-equality, MUST NOT extract or
        // leak old SHA-1 into create_update's file_sha1, gets strict HTTP 400 -> HOLD, and performs
        // ZERO second readbacks, ZERO PUTs, ZERO commits.
        // -----------------------------------------------------------------------
        let mut v2_same_len = v1_bytes.clone();
        v2_same_len[0] ^= 0xff;
        assert_eq!(v2_same_len.len(), v1_bytes.len());
        fs::write(&local_doc, &v2_same_len)?;
        let expected_same_len_sha1 = ::hex::encode(protocol_digest::Sha1::digest(&v2_same_len));
        let expected_same_len_sha256 = ::hex::encode(protocol_digest::Sha256::digest(&v2_same_len));
        let (creates_b, puts_b, commits_b, blobs_b, rej_b) = {
            let st = server.state.lock().unwrap();
            (
                st.create_update_bodies.len(),
                st.upload_put_count,
                st.commit_count,
                st.blob_downloads.len(),
                st.strict_400_create_update_rejections,
            )
        };
        assert!(sync.sync(false).is_err(), "same-size differing upload must HOLD on strict HTTP 400");
        {
            let st = server.state.lock().unwrap();
            assert_eq!(
                &st.blob_downloads[blobs_b..],
                &[node.id],
                "same-size differing upload must read old blob at most once for equality check, never re-read after 400"
            );
            assert_eq!(st.create_update_bodies.len(), creates_b + 1);
            let req_body = st.create_update_bodies.last().unwrap();
            assert_eq!(req_body["sha1"], json!(expected_same_len_sha1));
            assert_eq!(req_body["sha256"], json!(expected_same_len_sha256));
            assert!(
                req_body.get("file_sha1").is_none(),
                "equality check must NEVER leak/guess prior file_sha1 into create_update: {req_body}"
            );
            assert_eq!(st.strict_400_create_update_rejections, rej_b + 1);
            assert_eq!(st.upload_put_count, puts_b);
            assert_eq!(st.commit_count, commits_b);
            assert_eq!(st.nodes[&node.id].fver, 1);
            assert_eq!(st.nodes[&node.id].content, v1_bytes);
        }

        // -----------------------------------------------------------------------
        // Branch 3: SyntheticCapableMockOnly (explicitly NOT proof of real WPS V5 server contract)
        // Verifies that if a provider does accept omitted file_sha1, CloudSync sends exact new
        // sha1/sha256, commits cleanly, and confirms via exact same-id readback.
        // -----------------------------------------------------------------------
        fs::write(&local_doc, &v2_diff_len)?;
        server.state.lock().unwrap().checksumless_mode = ChecksumlessCreateUpdateMode::SyntheticCapableMockOnly;
        let (creates_b, puts_b, commits_b, blobs_b) = {
            let st = server.state.lock().unwrap();
            (
                st.create_update_bodies.len(),
                st.upload_put_count,
                st.commit_count,
                st.blob_downloads.len(),
            )
        };
        sync.sync(false)?;
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.create_update_bodies.len(), creates_b + 1);
            let req_body = st.create_update_bodies.last().unwrap();
            assert!(req_body.get("file_sha1").is_none());
            assert_eq!(req_body["sha1"], json!(expected_v2_sha1));
            assert_eq!(req_body["sha256"], json!(expected_v2_sha256));
            assert_eq!(st.upload_put_count, puts_b + 1);
            assert_eq!(st.commit_count, commits_b + 1);
            assert_eq!(
                &st.blob_downloads[blobs_b..],
                &[node.id],
                "checksumless commit confirmation must verify uploaded bytes via exact same-id readback"
            );
            assert_eq!(st.nodes[&node.id].fver, 2);
            assert_eq!(st.nodes[&node.id].content, v2_diff_len);
        }
        assert_eq!(
            sync.baseline.get("Root/doc.bin").map(|b| (b.remote_id, b.fver, b.fsha.as_str())),
            Some((node.id, 2, ""))
        );
        assert_eq!(fs::read(&local_doc)?, v2_diff_len);

        // Follow-up sync must be a clean no-op (zero create_update, zero PUT, zero commit).
        let (creates_b, puts_b, commits_b) = {
            let st = server.state.lock().unwrap();
            (st.create_update_bodies.len(), st.upload_put_count, st.commit_count)
        };
        sync.sync(false)?;
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.create_update_bodies.len(), creates_b);
            assert_eq!(st.upload_put_count, puts_b);
            assert_eq!(st.commit_count, commits_b);
            assert!(
                st.protocol_errors.is_empty(),
                "unexpected mock protocol errors: {:?}",
                st.protocol_errors
            );
        }
        Ok(())
    }
}
