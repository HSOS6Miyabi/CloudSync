use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    path::{Path, PathBuf},
};
use crate::{
    allow_roots::Binding,
    explorer_joint_policy_owner::{
        self as joint, Decision, ItemKey, Job, JointItem, JointOwner, JointPublicationProof,
        JointQueue, PositiveBadge,
    },
    explorer_processor_policy_vector::VerifiedPolicyGlyphState,
    processor_policy::{self, Compression, Effective, ManagedWriteRecipe, NameMode, Policy, Preview, Rule},
};

pub const EXPLORER_PROCESSOR_POLICY_FILE: &str = "explorer-processor-policy.json";
const EXPLORER_JOINT_QUEUE_DB: &str = "explorer-joint-queue.db";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExplorerProcessorPolicyConfig {
    pub policy: Policy,
    pub policy_digest: String,
    pub control_generation: u64,
    pub key_ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JointBadgeEvidence {
    KnownAbsent,
    Conflict(String),
    Failure(String),
}

pub fn write_verified_explorer_processor_policy(
    state_dir: &Path,
    binding: Binding,
    policy_revision: u64,
    default: Effective,
    rules: Vec<Rule>,
    control_generation: u64,
    key_ready: bool,
) -> Result<PathBuf> {
    ensure!(policy_revision > 0 && control_generation > 0, "policy_revision and control_generation must be >= 1");
    let wire = serde_json::json!({
        "binding": binding,
        "revision": policy_revision,
        "default": default,
        "rules": rules,
    });
    let policy: Policy = serde_json::from_value(wire).context("invalid processor policy")?;
    write_verified_processor_snapshot(state_dir, policy, control_generation, key_ready)
}

pub fn write_verified_processor_snapshot(
    state_dir: &Path,
    policy: Policy,
    control_generation: u64,
    key_ready: bool,
) -> Result<PathBuf> {
    ensure!(policy.revision() > 0 && control_generation > 0, "invalid processor snapshot generation");
    let policy_digest = ManagedWriteRecipe::policy_digest(&policy)
        .map_err(|e| anyhow::anyhow!("compute processor policy digest: {e}"))?;
    let cfg = ExplorerProcessorPolicyConfig {
        policy,
        policy_digest,
        control_generation,
        key_ready,
    };
    fs::create_dir_all(state_dir)?;
    let dest = state_dir.join(EXPLORER_PROCESSOR_POLICY_FILE);
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    let mut tmp = tempfile::NamedTempFile::new_in(state_dir)?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest)
        .map_err(|e| anyhow::anyhow!("atomic persist {}: {}", dest.display(), e.error))?;
    Ok(dest)
}

pub fn load_verified_explorer_processor_policy(
    state_dir: &Path,
) -> Result<Option<ExplorerProcessorPolicyConfig>> {
    let path = state_dir.join(EXPLORER_PROCESSOR_POLICY_FILE);
    let raw = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let cfg: ExplorerProcessorPolicyConfig =
        serde_json::from_slice(&raw).context("parse explorer-processor-policy.json")?;
    if cfg.control_generation == 0 || cfg.policy.revision() == 0 {
        return Ok(None);
    }
    let actual_digest = ManagedWriteRecipe::policy_digest(&cfg.policy)
        .map_err(|e| anyhow::anyhow!("verify processor policy digest: {e}"))?;
    if actual_digest != cfg.policy_digest {
        return Ok(None);
    }
    Ok(Some(cfg))
}

fn nonzero_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(tag.as_bytes());
    h.update(&[0]);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let mut out = *h.finalize().as_bytes();
    if out == [0; 32] {
        out[0] = 1;
    }
    out
}

fn effective_mask(e: Effective, key_ready: bool) -> Option<u8> {
    let preview = match processor_policy::preview(e, key_ready) {
        Preview::Provider => false,
        Preview::EncryptedSelfHosted => true,
        Preview::UnavailableMissingKey => return None,
    };
    let bits = (if e.content_crypt || e.name != NameMode::Plain { 1 } else { 0 })
        | (if e.compress != Compression::Off { 2 } else { 0 })
        | (if e.pack { 4 } else { 0 })
        | (if preview { 8 } else { 0 });
    Some(bits)
}

fn split_hex_identity(id: &str) -> Option<(u64, u64)> {
    let (v, f) = id.split_once(':')?;
    Some((u64::from_str_radix(v, 16).ok()?, u64::from_str_radix(f, 16).ok()?))
}

// The marker is created once, only for a new private queue. Its exclusive
// Windows handle is retained until SQLite closes. Neither an orphaned DB
// nor an orphaned marker is eligible for silent reconstruction.
struct QueueGrant {
    generation: [u8; 16],
    marker: File,
    root: PathBuf,
    root_id: String,
    state_id: String,
    expected: Option<[u8; 32]>,
}

fn ordinary_id(file: &File) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(info.nNumberOfLinks == 1 &&
        info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0,
        "joint queue requires an unaliased ordinary file");
    let id = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Ok(format!("{:x}:{id:x}", info.dwVolumeSerialNumber))
}

impl QueueGrant {
    fn acquire(root: &Path, db: &Path, generation: [u8; 16]) -> Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::io::Read;
        let state = db.parent().context("joint state folder")?;
        let root_id = super::file_id(root)?;
        let state_id = super::file_id(state)?;
        let existing = match fs::symlink_metadata(db) {
            Ok(m) => { ensure!(m.is_file(), "joint queue not regular"); true }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        for suffix in ["-journal", "-wal", "-shm"] {
            let mut side = db.as_os_str().to_owned();
            side.push(suffix);
            match fs::symlink_metadata(PathBuf::from(side)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(_) => anyhow::bail!("joint DB sidecar retained"),
            }
        }
        let mut marker = fs::OpenOptions::new().read(true).write(true)
            .create_new(!existing).share_mode(0)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(db.with_extension("owner-v1"))?;
        ordinary_id(&marker)?;
        let expected = if existing {
            ensure!(marker.metadata()?.len() == 32, "incomplete joint queue marker");
            let mut bytes = [0; 32];
            marker.read_exact(&mut bytes)?;
            Some(bytes)
        } else { None };
        Ok(Self { generation, marker, root: root.to_owned(), root_id, state_id, expected })
    }
    fn binding(&self, db: &Path, held: &File) -> Result<[u8; 32]> {
        let id = ordinary_id(held)?;
        ensure!(super::file_id(db)? == id && super::file_id(&self.root)? == self.root_id
            && super::file_id(db.parent().context("joint state folder")?)? == self.state_id,
            "joint queue file or workspace changed");
        Ok(nonzero_hash("joint-queue-v1", &[self.root_id.as_bytes(), self.state_id.as_bytes(),
            id.as_bytes(), ordinary_id(&self.marker)?.as_bytes(), &self.generation]))
    }
}

// Separate live ID1 proof. The real menu writer serializes changes with
// exclusions.lock and leaves the manual file even when the last rule is
// removed. Never create missing proof files.
struct ScopeFileLease { path:PathBuf, held:File, id:String }
impl ScopeFileLease {
    fn open(path:PathBuf,share:u32)->Result<Self>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let held=fs::OpenOptions::new().read(true).share_mode(share)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let id=ordinary_id(&held)?;
        ensure!(split_hex_identity(&id).is_some_and(|(vol,fid)|vol!=0&&fid!=0),"scope input physical identity unavailable");
        let out=Self{path,held,id};ensure!(out.current(),"scope input identity changed");Ok(out)
    }
    fn current(&self)->bool{
        fs::symlink_metadata(&self.path).is_ok_and(|m|m.file_type().is_file())&&
        ordinary_id(&self.held).ok().as_deref()==Some(self.id.as_str())&&
        super::file_id(&self.path).ok().as_deref()==Some(self.id.as_str())
    }
}
struct LiveScopeReinclude<'a> {
    state:&'a Path,target:&'a Path,relative:&'a str,item_id:(u64,u64),
    lock:ScopeFileLease,manual:ScopeFileLease,custom_path:PathBuf,custom:Option<ScopeFileLease>,
}
impl<'a> LiveScopeReinclude<'a>{
    fn acquire(state:&'a Path,target:&'a Path,relative:&'a str,item_id:(u64,u64))->Result<Self>{
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE};
        let lock=ScopeFileLease::open(state.join("exclusions.lock"),FILE_SHARE_READ|FILE_SHARE_WRITE)?;
        fs2::FileExt::try_lock_shared(&lock.held)?;
        let manual=ScopeFileLease::open(state.join("exclusions.manual.txt"),FILE_SHARE_READ)?;
        let custom_path=state.join("exclusions.txt");
        let custom=match fs::symlink_metadata(&custom_path){
            Ok(_)=>Some(ScopeFileLease::open(custom_path.clone(),FILE_SHARE_READ)?),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,
            Err(e)=>return Err(e.into()),
        };
        let guard=Self{state,target,relative,item_id,lock,manual,custom_path,custom};
        ensure!(guard.current(),"current explicit scope inclusion unavailable");Ok(guard)
    }
    fn inputs_current(&self)->bool{
        self.lock.current()&&self.manual.current()&&match &self.custom{
            Some(f)=>f.current(),
            None=>fs::symlink_metadata(&self.custom_path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        }
    }
    fn current(&self)->bool{
        use crate::allow_roots::Scope;
        let same=||super::file_id(self.target).ok().and_then(|s|split_hex_identity(&s))==Some(self.item_id);
        let included=||crate::exclusions::Rules::read(self.state).is_ok_and(|r|r.scope(self.relative)==Scope::Include);
        self.inputs_current()&&same()&&included()&&
            super::joint_scope_pin_observation(self.target).is_ok_and(|pin|!pin.unwrap_or(false))&&
            included()&&same()&&self.inputs_current()
    }
}
struct ScopedJointOwner<'a> {
    grant: &'a QueueGrant,
    lease: [u8; 32],
    db_path: PathBuf,
    item: Option<JointItem>,
    policy: Option<VerifiedPolicyGlyphState>,
    live_reinclude: Option<LiveScopeReinclude<'a>>,
}

impl JointOwner for ScopedJointOwner<'_> {
    fn lease_id(&self) -> Option<[u8; 32]> {
        Some(self.lease)
    }
    fn may_create_database(&self, path: &Path) -> bool {
        path == self.db_path && self.grant.expected.is_none()
    }
    fn owns_database(&self, path: &Path, held: &File) -> bool {
        path == self.db_path && self.grant.binding(path, held)
            .is_ok_and(|actual| self.grant.expected.is_none_or(|expected| expected == actual))
    }
    fn may_reopen_database(&self, path: &Path, held: &File) -> bool {
        self.grant.expected.is_some() && self.owns_database(path, held)
    }
    fn current(&self) -> Option<JointItem> {
        if self.live_reinclude.as_ref().is_some_and(|guard|!guard.current()){return None;}
        self.item
    }
    fn scope_reinclude_current(&self,old:joint::FullVector,next:joint::FullVector)->bool{
        old.item.excluded&&!next.item.excluded&&next.item.key==old.item.key&&
            next.item.scope_epoch>old.item.scope_epoch&&self.item==Some(next.item)&&
            self.live_reinclude.as_ref().is_some_and(|guard|guard.current())
    }
    fn current_policy(&self) -> Option<VerifiedPolicyGlyphState> {
        self.policy
    }
}

struct NativeReadbackProof<'a> {
    expected_job: Job,
    target: &'a Path,
    item_id: (u64, u64),
    state_dir: &'a Path,
    config: &'a ExplorerProcessorPolicyConfig,
    expected_lease: [u8; 32],
    expected_receipt: [u8; 32],
    verified_ok: bool,
    expected_states: &'a [super::CustomStateEntry],
    observe_again: &'a dyn Fn(&Path) -> Result<Option<Vec<super::CustomStateEntry>>>,
}

impl JointPublicationProof for NativeReadbackProof<'_> {
    fn verified(&self, owner_lease: [u8; 32], job: Job, receipt: [u8; 32]) -> bool {
        self.verified_ok
            && owner_lease == self.expected_lease
            && receipt == self.expected_receipt
            && receipt != [0; 32]
            && job == self.expected_job
            && super::file_id(self.target).ok().and_then(|s| split_hex_identity(&s)) == Some(self.item_id)
            // Every ACK verification must observe the current property store.
            && (self.observe_again)(self.target).is_ok_and(|states|
                states.as_deref() == Some(self.expected_states))
            && super::file_id(self.target).ok().and_then(|s| split_hex_identity(&s)) == Some(self.item_id)
            && load_verified_explorer_processor_policy(self.state_dir).ok().flatten().is_some_and(|cfg| {
                cfg.policy_digest == self.config.policy_digest
                    && cfg.control_generation == self.config.control_generation
                    && cfg.key_ready == self.config.key_ready
            })
    }
}

#[derive(Clone)]
struct TrackedItemMeta {
    scope_epoch: u64,
    last_excluded: bool,
    witness: Option<[u8; 32]>,
    catalog_generation: u64,
    last_source_digest: [u8; 32],
}

/// Match the exact V2 value emitted by native map_joint_property_entry and
/// processor_glyph_map::specs; parsed ids alone accept malformed raw strings.
fn joint_property_value(id: u8, icon: u16) -> Option<&'static str> {
    match (id, icon) {
        (1, 202) => Some("Included in sync scope / 已纳入同步范围"),
        (1, 231) => Some("Excluded from sync / 已排除同步"),
        (2, 232) => Some("Sync failed / 同步失败"),
        (2, 233) => Some("Sync conflict / 同步冲突"),
        (3, 241) => Some("Encryption enabled / 已启用加密"),
        (4, 242) => Some("Compression enabled / 已启用压缩"),
        (5, 243) => Some("Packing enabled / 已启用打包"),
        (6, 244) => Some("Self-hosted preview enabled / 已启用自托管缩略图"),
        _ => None,
    }
}

fn matches_joint_readback(states: &[super::CustomStateEntry], resources: &[(u8, u16)]) -> bool {
    states.len() == resources.len()
        && states.iter().zip(resources).all(|(st, &(pid, iid))| {
            st.id == i32::from(pid)
                && st.id_raw == pid.to_string()
                && joint_property_value(pid, iid) == Some(st.value.as_str())
                && st.icon_reference.ends_with(&format!(",-{iid}"))
        })
}

pub struct JointWorkspacePublisher {
    queue: JointQueue,
    grant: QueueGrant,
    db_path: PathBuf,
    lease: [u8; 32],
    owner_scope: [u8; 32],
    tracked: HashMap<(u64, u64, String), TrackedItemMeta>,
    // Volatile, bounded, single-use; never reconstructed from a durable attempt.
    native_readback_recovery: HashMap<String, (Job, bool)>,
}

impl JointWorkspacePublisher {
    pub fn open_fresh_if_configured(root: &Path, state_dir: &Path) -> Result<Option<Self>> {
        if load_verified_explorer_processor_policy(state_dir)?.is_none() {
            return Ok(None);
        }
        let Some(generation) = super::joint_generation(root)? else {
            return Ok(None);
        };
        Self::open_bound(root, state_dir, generation).map(Some)
    }

    #[cfg(test)]
    fn open_owned_queue(root: &Path, state_dir: &Path) -> Result<Self> {
        Self::open_bound(root, state_dir, [1; 16])
    }

    fn open_bound(root: &Path, state_dir: &Path, generation: [u8; 16]) -> Result<Self> {
        let db_path = state_dir.canonicalize()?.join(EXPLORER_JOINT_QUEUE_DB);
        let mut grant = QueueGrant::acquire(root, &db_path, generation)?;
        let root_id = &grant.root_id;
        let pid = std::process::id().to_le_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes();
        let lease = nonzero_hash("joint-lease", &[root_id.as_bytes(), &pid, &now]);
        let owner_scope = nonzero_hash("joint-owner-scope", &[root_id.as_bytes()]);
        let bootstrap = ScopedJointOwner {
            grant: &grant,
            lease,
            db_path: db_path.clone(),
            item: None,
            policy: None,
            live_reinclude: None,
        };
        let queue = if grant.expected.is_some() {
            JointQueue::reopen_existing(&db_path, &bootstrap)?
        } else {
            use std::io::Write;
            let queue = JointQueue::initialize_fresh(&db_path, &bootstrap)?;
            let binding = grant.binding(&db_path, queue.database_file())?;
            grant.marker.write_all(&binding)?;
            grant.marker.sync_all()?;
            grant.expected = Some(binding);
            queue
        };
        Ok(Self {
            grant,
            queue,
            db_path,
            lease,
            owner_scope,
            tracked: HashMap::new(),
            native_readback_recovery: HashMap::new(),
        })
    }

    pub fn publish_item(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
    ) -> Result<bool> {
        // Preserve the existing public API. The sync Client uses the checked
        // internal route below for diagnostics bound to its observed FileID.
        self.publish_item_bound(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,excluded,badge_evidence,None,false)
    }

    pub(crate) fn publish_item_for_observed_id(
        &mut self, root:&Path,state_dir:&Path,owner_epoch_label:&str,rel_path:&str,
        source_identity_tag:&str,excluded:bool,badge_evidence:&JointBadgeEvidence,
        expected_file_id:Option<&str>,
    )->Result<bool>{
        if !matches!(badge_evidence,JointBadgeEvidence::KnownAbsent)&&expected_file_id.is_none(){
            self.native_readback_recovery.remove(rel_path);
            return Ok(false);
        }
        self.publish_item_bound(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,excluded,badge_evidence,expected_file_id,true)
    }

    // Only volatile successful-native witnesses are eligible on idle. Never
    // scan durable pending rows or treat a restarted process as having success.
    pub(crate) fn idle_readback_paths(&self)->Vec<String>{
        let mut paths:Vec<_>=self.native_readback_recovery.keys().cloned().collect();
        paths.sort_unstable();
        paths
    }

    pub(crate) fn discard_idle_readback(&mut self,rel_path:&str){
        self.native_readback_recovery.remove(rel_path);
    }

    pub(crate) fn recover_idle_item_for_observed_id(
        &mut self,root:&Path,state_dir:&Path,owner_epoch_label:&str,rel_path:&str,
        source_identity_tag:&str,excluded:bool,badge_evidence:&JointBadgeEvidence,expected_file_id:&str,
    )->Result<bool>{
        // A previous path can clear all witnesses on registration/owner drift.
        // Do not fall through to the ordinary publisher for the remainder of a
        // now-stale snapshot, even if those durable queue rows are ready.
        if !self.native_readback_recovery.contains_key(rel_path){return Ok(false);}
        self.publish_item_bound(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,
            excluded,badge_evidence,Some(expected_file_id),true)
    }

    fn publish_item_bound(
        &mut self,root:&Path,state_dir:&Path,owner_epoch_label:&str,rel_path:&str,
        source_identity_tag:&str,excluded:bool,badge_evidence:&JointBadgeEvidence,
        expected_file_id:Option<&str>, live_client_scope:bool,
    )->Result<bool>{
        let generation = self.grant.generation;
        match super::joint_generation(root) {
            Ok(Some(live)) if live == generation => {}
            Ok(_) => { self.native_readback_recovery.clear(); return Ok(false); }
            Err(err) => { self.native_readback_recovery.clear(); return Err(err); }
        }
        let registration_drift = std::cell::Cell::new(false);
        let check_generation = || -> Result<()> {
            match super::joint_generation(root) {
                Ok(Some(live)) if live == generation => Ok(()),
                Ok(_) => { registration_drift.set(true); anyhow::bail!("joint registration changed"); }
                Err(err) => { registration_drift.set(true); Err(err) }
            }
        };
        let result = self.publish_with_native_terminal_bound_strict(root, state_dir, owner_epoch_label, rel_path, source_identity_tag,
            excluded, badge_evidence, expected_file_id, live_client_scope, |target, (rv, rf), (iv, file), is_dir, resources, terminal| {
                super::publish_in_generation(root, target, &generation, rv, rf, iv, file, is_dir, resources)?;
                check_generation()?;
                let readback = super::shell_read_joint_custom_states(root,target);
                // Retain only an actual successful native terminal with exact
                // registration on both sides of the initial failed read.
                check_generation()?;
                terminal.set(true);
                readback
            }, |target| {
                check_generation()?;
                let states = super::shell_read_joint_custom_states(root,target);
                check_generation()?;
                states
            });
        if registration_drift.get() { self.native_readback_recovery.clear(); }
        result
    }

    // Existing queue tests model a stable observer; production always uses
    // the live registration/property-store observer above.
    #[cfg(test)]
    fn publish_with(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
        publish: impl FnOnce(&Path, (u64, u64), (u64, u64), bool, &[(u8, u16)])
            -> Result<Vec<super::CustomStateEntry>>,
    ) -> Result<bool> {
        let observed = std::cell::RefCell::new(None);
        self.publish_with_live_readback(root, state_dir, owner_epoch_label, rel_path, source_identity_tag,
            excluded, badge_evidence, |target, root_id, item_id, is_dir, icons| {
                let states = publish(target, root_id, item_id, is_dir, icons)?;
                observed.replace(Some(states.clone()));
                Ok(states)
            }, |_| observed.borrow().clone().context("no fixture readback"))
    }

    #[cfg(test)]
    fn publish_with_live_readback(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
        publish: impl FnOnce(&Path, (u64, u64), (u64, u64), bool, &[(u8, u16)])
            -> Result<Vec<super::CustomStateEntry>>,
        observe_again: impl Fn(&Path) -> Result<Vec<super::CustomStateEntry>>,
    ) -> Result<bool> {
        self.publish_with_live_readback_for_id(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,
            excluded,badge_evidence,None,publish,observe_again)
    }

    #[cfg(test)]
    fn publish_with_live_readback_for_id(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
        expected_file_id: Option<&str>,
        publish: impl FnOnce(&Path, (u64, u64), (u64, u64), bool, &[(u8, u16)])
            -> Result<Vec<super::CustomStateEntry>>,
        observe_again: impl Fn(&Path) -> Result<Vec<super::CustomStateEntry>>,
    ) -> Result<bool> {
        self.publish_with_native_terminal_for_id(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,
            excluded,badge_evidence,expected_file_id,
            |target,rv,iv,is_dir,resources,_| publish(target,rv,iv,is_dir,resources),observe_again)
    }

    #[cfg(test)]
    fn publish_with_native_terminal_for_id(&mut self,root:&Path,state_dir:&Path,owner_epoch_label:&str,rel_path:&str,
        source_identity_tag:&str,excluded:bool,badge_evidence:&JointBadgeEvidence,
        expected_file_id:Option<&str>,
        publish:impl FnOnce(&Path,(u64,u64),(u64,u64),bool,&[(u8,u16)],&std::cell::Cell<bool>)->Result<Vec<super::CustomStateEntry>>,
        observe_again:impl Fn(&Path)->Result<Vec<super::CustomStateEntry>>,
    )->Result<bool>{
        self.publish_with_native_terminal_bound(root,state_dir,owner_epoch_label,rel_path,source_identity_tag,excluded,badge_evidence,expected_file_id,false,publish,observe_again)
    }
    #[cfg(test)]
    fn publish_with_native_terminal_bound(
        &mut self,root:&Path,state_dir:&Path,owner_epoch_label:&str,rel_path:&str,
        source_identity_tag:&str,excluded:bool,badge_evidence:&JointBadgeEvidence,
        expected_file_id:Option<&str>,live_client_scope:bool,
        publish:impl FnOnce(&Path,(u64,u64),(u64,u64),bool,&[(u8,u16)],&std::cell::Cell<bool>)->Result<Vec<super::CustomStateEntry>>,
        observe_again:impl Fn(&Path)->Result<Vec<super::CustomStateEntry>>,
    )->Result<bool>{
        // Historical fixtures supply semantic tuples rather than the native
        // projected wire shape. Exact valid Included fixture is omitted; an
        // explicitly empty old fixture still represents malformed readback.
        fn fixture_projection(states:Vec<super::CustomStateEntry>)->Option<Vec<super::CustomStateEntry>>{
            if states.is_empty(){return None;}
            Some(states.into_iter().filter(|s|!(s.id==1&&s.id_raw=="1"&&
                joint_property_value(1,202)==Some(s.value.as_str())&&s.icon_reference=="fixture,-202")).collect())
        }
        self.publish_with_native_terminal_bound_strict(root,state_dir,owner_epoch_label,rel_path,
            source_identity_tag,excluded,badge_evidence,expected_file_id,live_client_scope,
            |target,rv,iv,is_dir,resources,terminal|publish(target,rv,iv,is_dir,resources,terminal).map(fixture_projection),
            |target|observe_again(target).map(fixture_projection))
    }

    fn publish_with_native_terminal_bound_strict(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
        expected_file_id: Option<&str>, live_client_scope:bool,
        publish: impl FnOnce(&Path, (u64, u64), (u64, u64), bool, &[(u8, u16)], &std::cell::Cell<bool>)
            -> Result<Option<Vec<super::CustomStateEntry>>>,
        observe_again: impl Fn(&Path) -> Result<Option<Vec<super::CustomStateEntry>>>,
    ) -> Result<bool> {
        // Consume before any qualification. A second read error or drift
        // cannot indefinitely recycle this witness.
        let recovery = self.native_readback_recovery.remove(rel_path);
        let owner_current = || -> Result<bool> {
            Ok(super::file_id(root)? == self.grant.root_id
                && super::file_id(state_dir)? == self.grant.state_id
                && state_dir.canonicalize()?.join(EXPLORER_JOINT_QUEUE_DB) == self.db_path)
        };
        match owner_current() {
            Ok(true) => {}
            Ok(false) => { self.native_readback_recovery.clear(); return Ok(false); }
            Err(err) => { self.native_readback_recovery.clear(); return Err(err); }
        }
        if !crate::model::valid_path(rel_path) { return Ok(false); }
        let Some(cfg) = load_verified_explorer_processor_policy(state_dir)? else {
            return Ok(false);
        };
        let target = root.join(rel_path);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) if !m.file_type().is_symlink() => m,
            _ => return Ok(false),
        };
        let is_dir = meta.is_dir();
        let Some((root_vol, root_fid)) = super::file_id(root).ok().and_then(|s| split_hex_identity(&s)) else {
            return Ok(false);
        };
        let Some((item_vol, item_fid)) = super::file_id(&target).ok().and_then(|s| split_hex_identity(&s)) else {
            return Ok(false);
        };
        // Compare the event's observed physical identity here, where this
        // exact item ID becomes the durable key and native SetAsync target.
        // Path replacement after the caller's observation cannot retarget it.
        if expected_file_id.is_some_and(|id|split_hex_identity(id)!=Some((item_vol,item_fid))){
            return Ok(false);
        }

        let binding_bytes = serde_json::to_vec(cfg.policy.binding())?;
        let binding_digest = nonzero_hash("binding", &[&binding_bytes]);
        let path_digest = nonzero_hash("path", &[rel_path.as_bytes()]);
        let owner_epoch = nonzero_hash("owner-epoch", &[owner_epoch_label.as_bytes()]);
        let root_digest = nonzero_hash("root-key", &[&root_vol.to_le_bytes(), &root_fid.to_le_bytes()]);
        let item_digest = nonzero_hash("item-key", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes(), rel_path.as_bytes()]);
        let phys_digest = nonzero_hash("phys-key", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes()]);
        let logical_item = nonzero_hash("logical-item", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes(), rel_path.as_bytes()]);
        let source_digest = nonzero_hash("source-tag", &[source_identity_tag.as_bytes()]);

        let track_key = (item_vol, item_fid, rel_path.to_string());
        if !self.tracked.contains_key(&track_key) {
            let owner = ScopedJointOwner {
                grant: &self.grant, lease: self.lease, db_path: self.db_path.clone(),
                item: None, policy: None, live_reinclude: None,
            };
            let previous = self.queue.prior(&owner, ItemKey {
                root: root_digest, item: item_digest, physical: phys_digest,
            })?;
            let meta = match previous {
                Some(v) => TrackedItemMeta {
                    scope_epoch: v.item.scope_epoch, last_excluded: v.item.excluded,
                    catalog_generation: v.policy.catalog_generation,
                    last_source_digest: v.policy.source_digest,
                    witness: v.item.fresh_never_attempted,
                },
                None => TrackedItemMeta {
                    scope_epoch: 1, last_excluded: excluded, catalog_generation: 1,
                    last_source_digest: source_digest,
                    witness: Some(nonzero_hash("fresh-witness", &[&self.lease, &item_digest])),
                },
            };
            self.tracked.insert(track_key.clone(), meta);
        }
        let entry = self.tracked.get_mut(&track_key).context("joint tracking entry")?;
        if entry.last_excluded != excluded {
            entry.scope_epoch = entry.scope_epoch.saturating_add(1);
            entry.last_excluded = excluded;
        }
        if entry.last_source_digest != source_digest {
            entry.catalog_generation = entry.catalog_generation.saturating_add(1);
            entry.last_source_digest = source_digest;
        }
        let scope_epoch = entry.scope_epoch;
        let catalog_generation = entry.catalog_generation;

        let badge = match badge_evidence {
            JointBadgeEvidence::Failure(cause) => {
                PositiveBadge::Failure { cause: nonzero_hash("failure-cause", &[rel_path.as_bytes(), cause.as_bytes()]) }
            }
            JointBadgeEvidence::Conflict(cause) => {
                PositiveBadge::Conflict { cause: nonzero_hash("conflict-cause", &[rel_path.as_bytes(), cause.as_bytes()]) }
            }
            JointBadgeEvidence::KnownAbsent => {
                PositiveBadge::KnownAbsent { proof: nonzero_hash("absent-proof", &[rel_path.as_bytes(), &phys_digest]) }
            }
        };
        let fresh_witness = entry.witness;
        let joint_item = JointItem {
            key: ItemKey {
                root: root_digest,
                item: item_digest,
                physical: phys_digest,
            },
            owner_scope: self.owner_scope,
            owner_epoch,
            logical_item,
            binding_digest,
            path_digest,
            scope_epoch,
            excluded,
            badge,
            fresh_never_attempted: fresh_witness,
        };

        let policy_state = cfg
            .policy
            .resolve(cfg.policy.binding(), rel_path, true, cfg.key_ready)
            .ok()
            .and_then(|eff| effective_mask(eff, cfg.key_ready))
            .and_then(|mask| {
                let mut pd = *blake3::Hash::from_hex(&cfg.policy_digest).ok()?.as_bytes();
                if pd == [0; 32] {
                    pd[0] = 1;
                }
                let catalog_digest = nonzero_hash("catalog", &[&catalog_generation.to_le_bytes(), &source_digest]);
                let manifest_digest = nonzero_hash("manifest", &[&source_digest, rel_path.as_bytes()]);
                let state = VerifiedPolicyGlyphState {
                    owner_scope: self.owner_scope,
                    owner_epoch,
                    logical_item,
                    binding_digest,
                    path_digest,
                    catalog_generation,
                    catalog_digest,
                    manifest_digest,
                    source_digest,
                    control_generation: cfg.control_generation,
                    policy_revision: cfg.policy.revision(),
                    policy_digest: pd,
                    mask,
                };
                state.valid().then_some(state)
            });

        let key=joint_item.key;
        let probe=ScopedJointOwner{grant:&self.grant,lease:self.lease,db_path:self.db_path.clone(),
            item:None,policy:None,live_reinclude:None};
        let needs_reinclude=live_client_scope&&!excluded&&self.queue.scope_reinclude_pending(&probe,key)?;
        let live_reinclude=if needs_reinclude{
            if expected_file_id.is_none(){return Ok(false);}
            match LiveScopeReinclude::acquire(state_dir,&target,rel_path,(item_vol,item_fid)){
                Ok(guard)=>Some(guard),
                Err(_)=>return Ok(false),
            }
        }else{None};
        let owner = ScopedJointOwner {
            grant: &self.grant,
            lease: self.lease,
            db_path: self.db_path.clone(),
            item: Some(joint_item),
            policy: policy_state,
            live_reinclude,
        };

        // Only the exact current original job can recover. The recovery call
        // must not create a new row or write a newly named item.
        if recovery.is_some_and(|(job, dir)| dir != is_dir
            || job.vector.item != joint_item || Some(job.vector.policy) != policy_state) {
            return Ok(false);
        }
        // A historical visible-Included ACK is not new presentation authority.
        // Read its exact complete legacy vector under the current registration,
        // item and policy fence before creating a new presentation attempt.
        // Once attempted, uncertainty remains sticky; do not mint a volatile
        // recovery witness from a legacy migration.
        if policy_state.is_none()||owner.current()!=Some(joint_item){return Ok(false);}
        let legacy_before=if recovery.is_none(){
            // A simultaneous policy/source/scope change does not substitute
            // for exact legacy PKEY proof. If a CF revert removed the bag,
            // leave migration held rather than infer clearing authority.
            if let Some(old)=self.queue.legacy_included_ack(&owner,key)?{
                let Some(expected)=old.resources() else{return Ok(false);};
                let Some(states)=observe_again(&target)? else{return Ok(false);};
                if !matches_joint_readback(&states,&expected)||
                    super::file_id(&target).ok().and_then(|id|split_hex_identity(&id))!=Some((item_vol,item_fid)){
                    return Ok(false);
                }
                Some(states)
            }else{None}
        }else{None};
        let (job, states) = if let Some((job, _)) = recovery {
            if !self.queue.pending_exact(&owner, policy_state, job)? {
                return Ok(false);
            }
            // No begin_attempt or native publisher. Acknowledge rechecks
            // the exact durable pending job and owner before any ACK.
            (job, observe_again(&target)?)
        } else {
            let Decision::Ready(job) = joint::observe(&mut self.queue, &owner, policy_state)? else { return Ok(false); };
            if let Some(prior)=legacy_before.as_ref(){
                if observe_again(&target)?.as_deref()!=Some(prior.as_slice())||
                    super::file_id(&target).ok().and_then(|id|split_hex_identity(&id))!=Some((item_vol,item_fid)){
                    return Ok(false);
                }
            }
            if !joint::begin_attempt(&mut self.queue, &owner, policy_state, job)? {
                return Ok(false);
            }
            if owner.current()!=Some(joint_item){return Ok(false);}
            let Some(resources) = job.vector.resources() else { return Ok(false); };
            let terminal = std::cell::Cell::new(false);
            match publish(&target, (root_vol, root_fid), (item_vol, item_fid), is_dir, &resources, &terminal) {
                Ok(states) => (job, states),
                Err(err) => {
                    if legacy_before.is_none() && terminal.get() && self.native_readback_recovery.len() < 256
                        && super::file_id(&target).ok().and_then(|s| split_hex_identity(&s)) == Some((item_vol,item_fid))
                        && super::file_id(root).ok().as_deref() == Some(self.grant.root_id.as_str())
                        && super::file_id(state_dir).ok().as_deref() == Some(self.grant.state_id.as_str()) {
                        self.native_readback_recovery.insert(rel_path.to_owned(), (job, is_dir));
                    }
                    return Err(err);
                }
            }
        };
        let Some(resources) = job.vector.resources() else { return Ok(false); };
        // A changed policy or a path replacement during SetAsync/readback
        // must leave the durable attempt uncertain, even if the icons match.
        let Some(states)=states else{return Ok(false);};
        let display_resources:Vec<_>=resources.into_iter().filter(|&r|r!=(1,202)).collect();
        let matches_readback = matches_joint_readback(&states, &display_resources);
        let states_bytes = serde_json::to_vec(&states)?;
        let receipt = nonzero_hash(
            "joint-ack-receipt",
            &[
                &self.lease,
                &item_vol.to_le_bytes(),
                &item_fid.to_le_bytes(),
                &job.generation.to_le_bytes(),
                &states_bytes,
            ],
        );
        let proof = NativeReadbackProof {
            expected_job: job,
            target: &target,
            item_id: (item_vol, item_fid),
            state_dir,
            config: &cfg,
            expected_lease: self.lease,
            expected_receipt: receipt,
            verified_ok: matches_readback,
            expected_states: &states,
            observe_again: &observe_again,
        };
        let acked = joint::acknowledge(&mut self.queue, &owner, policy_state, job, receipt, &proof)?;
        Ok(acked)
    }
}
#[cfg(test)]
mod joint_queue_workspace_tests {
    use super::*;

    #[test]
    fn restart_requires_exclusive_marker_and_same_root_and_file() -> Result<()> {
        let state = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let db = state.path().join(EXPLORER_JOINT_QUEUE_DB);
        let open = || JointWorkspacePublisher::open_owned_queue(root.path(), state.path());
        let first = open()?;
        assert!(open().is_err());
        let original = first.lease;
        drop(first);
        let content = fs::read(&db)?;
        assert!(JointWorkspacePublisher::open_owned_queue(other.path(), state.path()).is_err());
        assert!(JointWorkspacePublisher::open_bound(root.path(), state.path(), [2; 16]).is_err());
        let second = open()?;
        assert_ne!(original, second.lease);
        drop(second);
        assert_eq!(fs::read(&db)?, content);
        fs::rename(&db, db.with_extension("retained"))?;
        assert!(open().is_err());
        assert!(!db.exists());
        fs::write(&db, &content)?;
        assert!(open().is_err());
        assert_eq!(fs::read(&db)?, content);
        Ok(())
    }

    #[test]
    fn unknown_queue_and_sqlite_sidecars_are_never_adopted() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        let db = state.path().join(EXPLORER_JOINT_QUEUE_DB);
        let open = || JointWorkspacePublisher::open_owned_queue(root.path(), state.path());
        for suffix in ["-journal", "-shm", "-wal"] {
            let side = state.path().join(format!("{EXPLORER_JOINT_QUEUE_DB}{suffix}"));
            fs::write(&side, b"keep")?;
            assert!(open().is_err());
            assert!(!db.exists());
            assert_eq!(fs::read(&side)?, b"keep");
            fs::remove_file(side)?;
        }
        fs::write(&db, b"foreign")?;
        assert!(open().is_err());
        assert!(!db.with_extension("owner-v1").exists());
        assert_eq!(fs::read(db)?, b"foreign");
        Ok(())
    }

    #[test]
    fn alias_or_damaged_marker_cannot_authorize_reopen() -> Result<()> {
        let state = tempfile::tempdir()?;
        let root = tempfile::tempdir()?;
        let db = state.path().join(EXPLORER_JOINT_QUEUE_DB);
        let open = || JointWorkspacePublisher::open_owned_queue(root.path(), state.path());
        drop(open()?);
        let bytes = fs::read(&db)?;
        let alias = state.path().join("alias");
        fs::hard_link(&db, &alias)?;
        assert!(open().is_err());
        fs::remove_file(alias)?;
        fs::write(db.with_extension("owner-v1"), [0; 32])?;
        assert!(open().is_err());
        assert_eq!(fs::read(db)?, bytes);
        Ok(())
    }

    fn fake_readback(resources: &[(u8, u16)]) -> Vec<super::super::CustomStateEntry> {
        resources.iter().map(|&(id, icon)| super::super::CustomStateEntry {
            id: id.into(), id_raw: id.to_string(), value: joint_property_value(id, icon).unwrap().into(),
            icon_reference: format!("fixture,-{icon}"),
        }).collect()
    }

    fn set_policy(state: &Path, generation: u64) -> Result<()> {
        write_verified_explorer_processor_policy(
            state, Binding::new("native", "queue-restart", "workspace").unwrap(),
            generation, Effective::default(), vec![], generation, true,
        )?;
        Ok(())
    }

    #[test]
    fn publisher_cross_process_receipts_and_pending_attempts() -> Result<()> {
        const CHILD: &str = "CLOUDSYNC_JOINT_QUEUE_TEST_CHILD";
        if let Some(dir) = std::env::var_os(CHILD) {
            let dir = PathBuf::from(dir);
            let root = dir.join("root");
            let state = dir.join("state");
            ensure!(state.join(EXPLORER_JOINT_QUEUE_DB).is_file(), "missing parent queue");
            let mut publisher = JointWorkspacePublisher::open_owned_queue(&root, &state)?;
            for name in ["ack", "pending", "missing"] {
                assert!(!publisher.publish_with(&root, &state, "epoch", name, "v1", false,
                    &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| panic!("unexpected replay {name}"))?);
            }
            assert!(publisher.publish_with(&root, &state, "epoch", "ack", "v2", true,
                &JointBadgeEvidence::KnownAbsent, |_, _, _, _, icons| {
                    assert_eq!(icons[0], (1, 231));
                    Ok(fake_readback(icons))
                })?);
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let state = dir.path().join("state");
        fs::create_dir(&root)?;
        fs::create_dir(&state)?;
        for name in ["ack", "pending", "missing"] {
            fs::write(root.join(name), b"sample")?;
        }
        set_policy(&state, 1)?;
        let mut publisher = JointWorkspacePublisher::open_owned_queue(&root, &state)?;
        assert!(publisher.publish_with(&root, &state, "epoch", "ack", "v1", false,
            &JointBadgeEvidence::KnownAbsent, |_, _, _, _, icons| Ok(fake_readback(icons)))?);
        assert!(!publisher.publish_with(&root, &state, "epoch", "pending", "v1", false,
            &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| Ok(vec![]))?);
        drop(publisher);
        let result = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "cloud::windows::joint_publisher::joint_queue_workspace_tests::publisher_cross_process_receipts_and_pending_attempts", "--nocapture"])
            .env(CHILD, dir.path()).output()?;
        ensure!(result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "child test did not pass: {} {}", String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr));
        let mut reopened = JointWorkspacePublisher::open_owned_queue(&root, &state)?;
        assert!(!reopened.publish_with(&root, &state, "epoch", "ack", "v2", true,
            &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| panic!("lost generation"))?);
        let db = rusqlite::Connection::open_with_flags(state.join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let stats: (i64, i64, i64) = db.query_row(
            "SELECT count(*),sum(attempt),max(generation) FROM explorer_joint_policy_item_v1",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        assert_eq!(stats, (2, 1, 2));
        Ok(())
    }

    #[test]
    fn observed_diagnostic_file_id_mismatch_never_dispatches_or_creates_row() -> Result<()> {
        let root=tempfile::tempdir()?;
        let state=tempfile::tempdir()?;
        let path=root.path().join("item");
        fs::write(&path,b"prior")?;
        let prior=super::super::file_id(&path)?;
        fs::rename(&path,root.path().join("prior"))?;
        fs::write(&path,b"replacement")?;
        let current=super::super::file_id(&path)?;
        assert_ne!(prior,current);
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        let badge=JointBadgeEvidence::Failure("fixture cause".into());
        for id in [prior.as_str(),"invalid"]{
            assert!(!publisher.publish_with_live_readback_for_id(root.path(),state.path(),"epoch","item","v1",false,
                &badge,Some(id),|_,_,_,_,_|panic!("retargeted diagnostic"), |_|panic!("unexpected readback"))?);
        }
        let db=rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let rows:i64=db.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1",[],|r|r.get(0))?;
        assert_eq!(rows,0);drop(db);
        let observed=std::cell::RefCell::new(Vec::new());
        // Explicit fixture of a new diagnostic observed on the replacement.
        assert!(publisher.publish_with_live_readback_for_id(root.path(),state.path(),"epoch","item","v1",false,
            &badge,Some(current.as_str()),|_,_,id,_,icons|{
                assert_eq!(Some(id),split_hex_identity(&current));
                assert_eq!(icons[1],(2,232));
                let fake=fake_readback(icons);observed.replace(fake.clone());Ok(fake)
            }, |_|Ok(observed.borrow().clone()))?);
        Ok(())
    }

    #[test]
    fn replacing_item_during_publication_does_not_acknowledge_its_predecessor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        let path = root.path().join("file");
        fs::write(&path, b"original")?;
        set_policy(state.path(), 1)?;
        let mut publisher = JointWorkspacePublisher::open_owned_queue(root.path(), state.path())?;
        assert!(!publisher.publish_with(root.path(), state.path(), "epoch", "file", "v1", false,
            &JointBadgeEvidence::KnownAbsent, |target, _, _, _, icons| {
                fs::rename(target, root.path().join("prior"))?;
                fs::write(target, b"replacement")?;
                Ok(fake_readback(icons))
            })?);
        drop(publisher);
        let db = rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let pending: i64 = db.query_row(
            "SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=1 AND ack IS NULL AND receipt IS NULL",
            [], |r| r.get(0))?;
        assert_eq!(pending, 1);
        Ok(())
    }

    #[test]
    fn actual_manual_scope_reinclude_rejects_wrong_object_and_drift_before_ack() -> Result<()> {
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        let badge=JointBadgeEvidence::Conflict("same-conflict".into());
        for name in ["first","stale"] {
            fs::write(root.path().join(name),b"ordinary data")?;
            crate::exclusions::set_manual(state.path(),name,true)?;
            let id=super::super::file_id(&root.path().join(name))?;
            let readback=std::cell::RefCell::new(Vec::new());
            assert!(publisher.publish_with_native_terminal_bound(root.path(),state.path(),"epoch",name,"v1",true,&badge,Some(&id),true,
                |_,_,_,_,icons,_|{assert_eq!(icons[0],(1,231));assert_eq!(icons[1],(2,233));let states=fake_readback(icons);readback.replace(states.clone());Ok(states)},
                |_|Ok(readback.borrow().clone()))?);
        }
        crate::exclusions::set_manual(state.path(),"first",false)?;
        let first=super::super::file_id(&root.path().join("first"))?;
        let other=super::super::file_id(&root.path().join("stale"))?;
        assert!(!publisher.publish_with_native_terminal_bound(root.path(),state.path(),"epoch","first","v1",false,&badge,Some(&other),true,
            |_,_,_,_,_,_|panic!("wrong physical item must not publish"), |_|panic!("wrong item readback"))?);
        let readback=std::cell::RefCell::new(Vec::new());
        assert!(!publisher.publish_with_native_terminal_bound(root.path(),state.path(),"epoch","first","v1",false,&badge,None,true,
            |_,_,_,_,_,_|panic!("missing physical item must not publish"), |_|panic!("missing item readback"))?);
        assert!(publisher.publish_with_native_terminal_bound(root.path(),state.path(),"epoch","first","v1",false,&badge,Some(&first),true,
            |_,_,_,_,icons,_|{assert_eq!(icons[0],(1,202));assert_eq!(icons[1],(2,233));let states=fake_readback(icons);readback.replace(states.clone());Ok(states)},
            |_|Ok(readback.borrow().clone()))?);
        crate::exclusions::set_manual(state.path(),"stale",false)?;
        assert!(!publisher.publish_with_native_terminal_bound(root.path(),state.path(),"epoch","stale","v1",false,&badge,Some(&other),true,
            |_,_,_,_,icons,_|{
                // An external optional rules file appeared during the native
                // call. The held manual input is not authority for this drift.
                fs::write(state.path().join("exclusions.txt"),b"path:stale")?;
                let states=fake_readback(icons);readback.replace(states.clone());Ok(states)
            }, |_|Ok(readback.borrow().clone()))?);
        drop(publisher);
        let db=rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let pending:i64=db.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=1 AND ack IS NOT NULL",[],|r|r.get(0))?;
        assert_eq!(pending,1);
        Ok(())
    }

    #[test]
    fn idle_readback_snapshot_only_contains_volatile_witness_and_stale_keys_never_publish() -> Result<()> {
        let root=tempfile::tempdir()?;
        let state=tempfile::tempdir()?;
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        let badge=JointBadgeEvidence::KnownAbsent;
        for name in ["witness","no-terminal"]{
            let path=root.path().join(name);fs::write(&path,b"sample")?;
            let id=super::super::file_id(&path)?;
            assert!(publisher.publish_with_native_terminal_for_id(root.path(),state.path(),
                "epoch",name,"v1",false,&badge,Some(&id),|_,_,_,_,_,terminal|{
                    terminal.set(name=="witness");anyhow::bail!("synthetic read error")
                }, |_|panic!("no initial readback")).is_err());
        }
        let paths=publisher.idle_readback_paths();
        assert_eq!(paths,vec!["witness".to_owned()]);
        publisher.discard_idle_readback("witness");
        assert!(publisher.idle_readback_paths().is_empty());
        for name in ["witness","no-terminal","never-observed"]{
            // No native registration query or publication may happen here.
            assert!(!publisher.recover_idle_item_for_observed_id(root.path(),state.path(),
                "epoch",name,"v1",false,&badge,"unqualified")?);
        }
        drop(publisher);
        let mut reopened=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        assert!(reopened.idle_readback_paths().is_empty());
        assert!(!reopened.recover_idle_item_for_observed_id(root.path(),state.path(),"epoch","witness",
            "v1",false,&badge,"unqualified")?);
        Ok(())
    }

    #[test]
    fn same_process_native_terminal_allows_only_one_exact_readback_recovery() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        set_policy(state.path(), 1)?;
        let mut publisher = JointWorkspacePublisher::open_owned_queue(root.path(), state.path())?;
        let badge = JointBadgeEvidence::KnownAbsent;
        let names = ["good", "wrong-value", "source-drift", "no-terminal", "replaced", "wrong-job", "second-error", "restart"];
        for name in names {
            fs::write(root.path().join(name), b"sample")?;
            let id = super::super::file_id(&root.path().join(name))?;
            let written = std::cell::Cell::new(0);
            assert!(publisher.publish_with_native_terminal_for_id(root.path(), state.path(),
                "epoch", name, "v1", false, &badge, Some(&id),
                |_, _, _, _, _, terminal| {
                    written.set(written.get()+1);
                    terminal.set(name != "no-terminal");
                    anyhow::bail!("synthetic initial read error")
                }, |_| panic!("no initial ACK readback")).is_err());
            assert_eq!(written.get(), 1);
            assert_eq!(publisher.native_readback_recovery.contains_key(name), name!="no-terminal");
        }
        let old_path=root.path().join("replaced");
        fs::rename(&old_path, root.path().join("retained"))?;
        fs::write(&old_path, b"new object")?;
        let (job, _)=publisher.native_readback_recovery.get_mut("wrong-job").unwrap();
        job.generation+=1;
        for name in names.into_iter().filter(|n|*n!="restart") {
            let reads=std::cell::Cell::new(0);
            let expected_id=super::super::file_id(&root.path().join(name))?;
            let result=publisher.publish_with_native_terminal_for_id(root.path(), state.path(),
                "epoch", name, if name=="source-drift" {"v2"} else {"v1"}, false, &badge, Some(&expected_id),
                |_, _, _, _, _, _| panic!("replayed native publication"),
                |_| {
                    reads.set(reads.get()+1);
                    if name=="second-error" { anyhow::bail!("synthetic recovery read error"); }
                    let mut states=fake_readback(&[(1,202)]);
                    if name=="wrong-value" { states[0].value.clear(); }
                    Ok(states)
                });
            if name=="second-error" { assert!(result.is_err()); }
            else { assert_eq!(result?, name=="good"); }
            match name {
                "good" => assert_eq!(reads.get(),4),
                "wrong-value"|"second-error" => assert_eq!(reads.get(),1),
                _ => assert_eq!(reads.get(),0),
            }
            assert!(!publisher.native_readback_recovery.contains_key(name));
        }
        assert!(!publisher.publish_with_native_terminal_for_id(root.path(),state.path(),
            "epoch","second-error","v1",false,&badge,None,
            |_,_,_,_,_,_| panic!("native retry"), |_| panic!("readback retry"))?);
        // Reopened pending row has no volatile native success witness; never
        // invent terminal success from a matching property value.
        drop(publisher);
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        assert!(!publisher.publish_with_native_terminal_for_id(root.path(),state.path(),
            "epoch","restart","v1",false,&badge,None,
            |_,_,_,_,_,_| panic!("replayed on restart"), |_| panic!("unqualified readback on restart"))?);
        drop(publisher);
        let db=rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let count:i64=db.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=1 AND ack IS NULL AND receipt IS NULL",
            [],|r|r.get(0))?;
        let acked:i64=db.query_row("SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=0 AND ack IS NOT NULL AND receipt IS NOT NULL",
            [],|r|r.get(0))?;
        assert_eq!((count,acked),(7,1));
        Ok(())
    }

    #[test]
    fn strict_projected_empty_is_not_malformed_or_unknown() -> Result<()> {
        let root=tempfile::tempdir()?;
        let state=tempfile::tempdir()?;
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        for (name,exact) in [("exact-empty",true),("unknown",false)]{
            fs::write(root.path().join(name),b"sample")?;
            let result=publisher.publish_with_native_terminal_bound_strict(
                root.path(),state.path(),"epoch",name,"v1",false,&JointBadgeEvidence::KnownAbsent,
                None,false,|_,_,_,_,semantic,_|{
                    assert_eq!(semantic,&[(1,202)]);
                    Ok(exact.then(Vec::new))
                },|_|Ok(exact.then(Vec::new)))?;
            assert_eq!(result,exact);
        }
        assert!(!publisher.publish_with_native_terminal_bound_strict(
            root.path(),state.path(),"epoch","unknown","v1",false,&JointBadgeEvidence::KnownAbsent,
            None,false,|_,_,_,_,_,_|panic!("uncertain empty cannot be replayed"),|_|panic!("no recovery"))?);
        let semantic=[(1,202),(3,241),(5,243)];
        let display=semantic.into_iter().filter(|&p|p!=(1,202)).collect::<Vec<_>>();
        assert!(matches_joint_readback(&fake_readback(&display),&display));
        assert!(matches_joint_readback(&fake_readback(&[(1,231)]),&[(1,231)]));
        Ok(())
    }

    #[test]
    fn legacy_visible_ack_requires_actual_full_readback_before_any_revision_write() -> Result<()> {
        let root=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let name="legacy";fs::write(root.path().join(name),b"sample")?;
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        // Produce a normal fixture ACK, then construct exact old-format
        // durable bytes to exercise migration without an OS or old binary.
        assert!(publisher.publish_with_native_terminal_bound_strict(
            root.path(),state.path(),"epoch",name,"v1",false,&JointBadgeEvidence::KnownAbsent,
            None,false,|_,_,_,_,_,_|Ok(Some(Vec::new())),|_|Ok(Some(Vec::new())))?);
        let db=rusqlite::Connection::open(&publisher.db_path)?;
        let raw:Vec<u8>=db.query_row("SELECT desired FROM explorer_joint_policy_item_v1",[],|r|r.get(0))?;
        let mut prior:joint::FullVector=serde_json::from_slice(&raw)?;
        prior.presentation_revision=0;
        let legacy=serde_json::to_vec(&prior)?;
        assert_eq!(db.execute("UPDATE explorer_joint_policy_item_v1 SET desired=?1,ack=?1,receipt=?2",
            rusqlite::params![legacy,[77u8;32].as_slice()])?,1);
        // A current legitimate badge advancement must not bypass missing
        // prior display proof; no native write is permitted.
        assert!(!publisher.publish_with_native_terminal_bound_strict(
            root.path(),state.path(),"epoch",name,"v1",false,&JointBadgeEvidence::Conflict("new".into()),
            None,false,|_,_,_,_,_,_|panic!("legacy missing readback must hold"),|_|Ok(None))?);
        let generation:i64=db.query_row("SELECT generation FROM explorer_joint_policy_item_v1",[],|r|r.get(0))?;
        assert_eq!(generation,1);
        let observed=std::cell::RefCell::new(fake_readback(&[(1,202)]));
        let writes=std::cell::Cell::new(0);
        assert!(publisher.publish_with_native_terminal_bound_strict(
            root.path(),state.path(),"epoch",name,"v1",false,&JointBadgeEvidence::KnownAbsent,
            None,false,|_,_,_,_,semantic,_|{
                assert_eq!(semantic,&[(1,202)]);writes.set(writes.get()+1);
                observed.replace(Vec::new());Ok(Some(Vec::new()))
            },|_|Ok(Some(observed.borrow().clone())))?);
        assert_eq!(writes.get(),1);
        let (generation,ack):(i64,Vec<u8>)=db.query_row("SELECT generation,ack FROM explorer_joint_policy_item_v1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let ack:joint::FullVector=serde_json::from_slice(&ack)?;
        assert_eq!(generation,2);assert_eq!(ack.presentation_revision,1);
        assert_eq!(ack.item,prior.item);assert_eq!(ack.policy,prior.policy);
        Ok(())
    }

    fn owned_plus_product_fixture()->Result<(tempfile::TempDir,crate::large_file_chunk_local::RootLease)> {
        ensure!(std::env::var("CLOUDSYNC_PLUS_PRODUCT_ACTUAL").as_deref()==Ok("1"));
        ensure!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()==Ok("1"));
        ensure!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()==Ok("1"));
        ensure!(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_some());
        let parent=PathBuf::from(std::env::var_os("CLOUDSYNC_PLUS_PRODUCT_PARENT").context("owned test parent")?);
        ensure!(parent.is_absolute()&&parent.canonicalize()?==parent&&parent.read_dir()?.next().is_none());
        let lease=crate::large_file_chunk_local::RootLease::open(&parent)?;
        let mut dir=tempfile::Builder::new().prefix("plus-product-").tempdir_in(&parent)?;
        ensure!(dir.path().parent()==Some(parent.as_path()));
        dir.disable_cleanup(true);
        Ok((dir,lease))
    }

    #[test]
    #[ignore = "requires explicitly authorized fresh private Windows CF/Explorer fixture"]
    fn owned_v2_projected_display_actual() -> Result<()> {
        use crate::{cloud,explorer_joint_v3_publisher::create_private_dir,processor_policy::{Kind,Patch}};
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product projection fixture";
        let root=base.join("v2-root");let state=base.join("v2-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        ensure!(!cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?);
        write_verified_explorer_processor_policy(&state,Binding::new("native","plus-projection","owned").unwrap(),
            1,Effective::default(),vec![Rule{kind:Kind::File,path:"processor.bin".into(),
                patch:Patch{compress:Some(Compression::Zstd),..Default::default()}}],1,true)?;
        let mut provider=cloud::Provider::start_with_options(&root,"http://127.0.0.1:9".into(),
            "owned-plus-projection".into(),false,true)?;
        let mut item_ids=Vec::new();
        let v2=(||->Result<()>{
            let q=cloud::shell_query_sync_root(&root)?;
            ensure!(q.by_id_property_ids==[1,2,3,4,5,6]&&q.by_folder_property_ids==q.by_id_property_ids);
            let mut publisher=cloud::JointWorkspacePublisher::open_fresh_if_configured(&root,&state)?.context("V2 queue")?;
            for (name,excluded,expected) in [
                ("plain.bin",false,vec![]),
                ("processor.bin",false,vec![(4u8,242u16),(6,244)]),
                ("excluded.bin",true,vec![(1,231)]),
            ]{
                let file=root.join(name);fs::write(&file,PAYLOAD)?;
                if excluded{
                    // Match the existing V2 service_policy/native restart fixture.
                    use std::os::windows::ffi::OsStrExt;
                    unsafe extern "C" {
                        fn cs_cache_policy(path:*const u16,id:*const u8,len:u32,action:i32)->i32;
                    }
                    let path:Vec<u16>=file.as_os_str().encode_wide().chain([0]).collect();
                    let hr=unsafe{cs_cache_policy(path.as_ptr(),std::ptr::null(),0,1)};
                    ensure!(hr>=0,"owned V2 exclusion: {hr:#x}");
                    ensure!(cloud::placeholder_is_excluded(&file)?==Some(true));
                    cloud::shell_sync_status(&file,cloud::ShellSyncState::Excluded);
                    let flags=cloud::shell_read_sync_flags(&file)?.unwrap_or_default();
                    ensure!(flags&0x104==0x100,"owned V2 exclusion flags={flags:#x}");
                }
                let id=cloud::file_id(&file)?;item_ids.push((file.clone(),id.clone()));
                ensure!(publisher.publish_item(&root,&state,"epoch",name,"v1",excluded,&JointBadgeEvidence::KnownAbsent)?);
                let observed=super::super::shell_read_joint_custom_states(&root,&file)?.context("V2 exact strict display")?;
                ensure!(matches_joint_readback(&observed,&expected));
                let public=cloud::shell_read_item_properties(&file)?;
                ensure!(public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(&file)?==id);
                ensure!(!publisher.publish_item(&root,&state,"epoch",name,"v1",excluded,&JointBadgeEvidence::KnownAbsent)?);
                println!("PLUS_PRODUCT_V2 {name} exact={expected:?}");
            }
            Ok(())
        })();
        ensure!(cloud::file_id(&root)?==root_id);
        if let Err(error)=provider.disconnect(){std::mem::forget(provider);return Err(error);}
        drop(provider);
        ensure!(cloud::file_id(&root)?==root_id&&cloud::owned_root(&root)?&&cloud::explorer_registered(&root)?);
        cloud::revert_tree(&root,false)?;
        ensure!(cloud::file_id(&root)?==root_id);
        cloud::unregister(&root)?;
        let q=cloud::shell_query_sync_root(&root)?;
        ensure!(!q.registry_present&&!q.by_id_found&&!q.by_folder_found&&q.cf_definitely_absent&&cloud::file_id(&root)?==root_id);
        for (file,id) in &item_ids{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        v2?;ensure!(item_ids.len()==3);lease.verify()?;
        println!("PLUS_PRODUCT_V2_RETIRED four-way absence same physical items and content preserved; no pixels");
        Ok(())
    }

    #[test]
    #[ignore = "requires explicitly authorized fresh private Windows CF/Explorer fixture"]
    fn owned_v3_projected_display_actual() -> Result<()> {
        use crate::{cloud,explorer_joint_v3_publisher::{create_private_dir,JointV3RootOwner,
            JointV3ConfiguredPolicy,read_joint_v3_custom_states_strict}};
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product projection fixture";
        let root=base.join("v3-root");let state=base.join("v3-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        let mut owner=JointV3RootOwner::register_fresh_root(&state,&root)?;
        let mut item_ids=Vec::new();
        let v3=(||->Result<()>{
            owner.connect_cf()?;
            let q=cloud::shell_query_sync_root(&root)?;
            ensure!(q.by_id_property_ids==[1,2,3,4,5,6,7]&&q.by_folder_property_ids==q.by_id_property_ids);
            for (name,policy,expected) in [
                ("plain.bin",JointV3ConfiguredPolicy::included_plain(),vec![]),
                ("processor.bin",JointV3ConfiguredPolicy{crypt_configured:true,..Default::default()},vec![(3u8,241u16)]),
                ("excluded.bin",JointV3ConfiguredPolicy{included:false,..Default::default()},vec![(1,231)]),
            ]{
                let file=root.join(name);fs::write(&file,PAYLOAD)?;
                let id=cloud::file_id(&file)?;item_ids.push((file.clone(),id.clone()));
                let receipt=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(receipt.published_resources==expected&&!receipt.id5_published&&!receipt.id7_published);
                let observed=read_joint_v3_custom_states_strict(&root,&file)?;
                ensure!(observed==receipt.readback_states&&matches_joint_readback(&observed,&expected));
                let public=cloud::shell_read_item_properties(&file)?;
                ensure!(public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(&file)?==id);
                let again=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(again.ack_digest==receipt.ack_digest&&again.published_resources==receipt.published_resources);
                println!("PLUS_PRODUCT_V3 {name} exact={expected:?}");
            }
            Ok(())
        })();
        ensure!(cloud::file_id(&root)?==root_id);
        let retired=owner.retire_and_unregister()?;
        ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent&&retired.plain_tree_verified);
        ensure!(cloud::file_id(&root)?==root_id);
        for (file,id) in &item_ids{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        v3?;ensure!(item_ids.len()==3);lease.verify()?;
        println!("PLUS_PRODUCT_V3_RETIRED four-way absence same physical items and content preserved; policy-only, no pixels");
        Ok(())
    }

    // Independent visual-only acceptance. Deliberately not called by the
    // ordinary product fixture, and never a substitute for its strict PKEY test.
    #[test]
    #[ignore = "requires independently authorized fresh private V3 Explorer Details capture"]
    fn owned_v3_projected_details_visual() -> Result<()> {
        use crate::{cloud, explorer_joint_v3_publisher::{create_private_dir,JointV3RootOwner,
            JointV3ConfiguredPolicy,read_joint_v3_custom_states_strict,observe_joint_v3_registration,owned_root_joint_v3}};
        use std::io::{BufRead,Read,Write};
        use std::time::Duration;
        ensure!(std::env::var("CLOUDSYNC_PLUS_VISUAL_ACTUAL").as_deref()==Ok("EXACT_OWNED_V3_DETAILS"));
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product visual projection fixture";
        let root=base.join("v3-visual-root");
        let state=base.join("v3-visual-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        let mut owner=JointV3RootOwner::register_fresh_root(&state,&root)?;
        let generation=owner.registration_generation_hex();
        let mut files=Vec::new();
        let capture=(||->Result<()>{
            owner.connect_cf()?;
            owner.verify_live_owner()?;
            let q=cloud::shell_query_sync_root(&root)?;
            let verify_v3_registration=|owner:&JointV3RootOwner,sample:&cloud::SyncRootQueryReport|->Result<()>{
                // Generic shell diagnostic calls legacy/V2 cs_root_owned. A
                // genuine V3 identity must fail that decoder with S_FALSE;
                // it is not absence or evidence for V3. The explicit V3
                // observation verifies both WinRT views/definitions/contexts
                // and the held CF binding twice, plus current owner authority.
                owner.verify_live_owner()?;
                let observed=observe_joint_v3_registration(&root)?.context("current V3 live registration")?;
                let observed_hex=observed.generation.iter().map(|b|format!("{b:02x}")).collect::<String>();
                let same_generation=observed_hex==generation;
                let same_root=format!("{:x}:{:x}",observed.root_volume,observed.root_file)==root_id;
                let actual_v3_owned=owned_root_joint_v3(&root,Some(&observed.generation),observed.root_volume,observed.root_file)?;
                println!("PLUS_VISUAL_V3_QUERY legacy_cf_hr={} legacy_cf_owned={} cf_absent={} registry={} registry_hr={} by_id_hr={} by_folder_hr={} exact_v3_owned={} same_generation={} same_root={}",
                    sample.cf_owned_hr,sample.cf_owned,sample.cf_definitely_absent,sample.registry_present,sample.registry_hr,sample.by_id_hr,sample.by_folder_hr,actual_v3_owned,same_generation,same_root);
                ensure!(!sample.cf_owned&&sample.cf_owned_hr==1&&!sample.cf_definitely_absent);
                ensure!(sample.registry_present&&sample.registry_hr==0&&sample.by_id_found&&sample.by_id_hr==0&&sample.by_folder_found&&sample.by_folder_hr==0&&
                    !sample.by_id_id.is_empty()&&sample.by_id_id==sample.expected_id&&sample.by_id_id==sample.by_folder_id&&
                    sample.by_id_property_ids==[1,2,3,4,5,6,7]&&sample.by_folder_property_ids==sample.by_id_property_ids);
                ensure!(same_generation&&same_root&&actual_v3_owned);
                Ok(())
            };
            verify_v3_registration(&owner,&q)?;
            for (name,policy,expected) in [
                ("01-plain.bin",JointV3ConfiguredPolicy::included_plain(),vec![]),
                ("02-processor.bin",JointV3ConfiguredPolicy{crypt_configured:true,..Default::default()},vec![(3u8,241u16)]),
                ("03-excluded.bin",JointV3ConfiguredPolicy{included:false,..Default::default()},vec![(1,231)]),
            ] {
                let file=root.join(name);
                fs::write(&file,PAYLOAD)?;
                let id=cloud::file_id(&file)?;
                files.push((file.clone(),id.clone(),expected.clone()));
                let receipt=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(receipt.published_resources==expected&&!receipt.id5_published&&!receipt.id7_published);
            }
            let verify=||->Result<()>{
                lease.verify()?;
                ensure!(cloud::file_id(&root)?==root_id);
                owner.verify_live_owner()?;
                let now=cloud::shell_query_sync_root(&root)?;
                verify_v3_registration(&owner,&now)?;
                ensure!(now.by_id_id==q.by_id_id&&now.by_folder_id==q.by_folder_id);
                for (file,id,expected) in &files{
                    let observed=read_joint_v3_custom_states_strict(&root,file)?;
                    let public=cloud::shell_read_item_properties(file)?;
                    ensure!(matches_joint_readback(&observed,expected)&&public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(file)?==*id);
                }
                Ok(())
            };
            verify()?;
            let ready=serde_json::json!({
                "stage":"ready","generation":generation,"root":root,"root_id":root_id,
                "fqid":q.by_id_id,"files":files.iter().map(|(path,id,expected)|serde_json::json!({"path":path,"file_id":id,"projected":expected})).collect::<Vec<_>>(),
                "policy_only":true,"native_registered_ids":[1,2,3,4,5,6,7]
            });
            println!("PLUS_VISUAL_JSON:{ready}");
            std::io::stdout().flush()?;
            let (tx,rx)=std::sync::mpsc::sync_channel(1);
            // Detached reader may wait for EOF; no retry or forced termination.
            // Only the bounded message can authorize acceptance, never publication.
            std::thread::spawn(move||{
                let mut line=Vec::new();
                let result=std::io::stdin().lock().take(128).read_until(b'\n',&mut line)
                    .map(|_|line);
                let _=tx.send(result);
            });
            let line=rx.recv_timeout(Duration::from_secs(90))??;
            let text=std::str::from_utf8(&line)?;
            ensure!(text==format!("capture-complete:{generation}\n"),"visual capture not confirmed");
            // Controller must have restored/closed only its owned view and
            // released its no-delete leases before sending the exact token.
            verify()?;
            Ok(())
        })();
        // Even failed capture is not fixture success. Normal own-root retirement
        // remains mandatory; no alternate root, forced unregister or retry.
        ensure!(cloud::file_id(&root)?==root_id);
        let retired=owner.retire_and_unregister()?;
        ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent&&retired.plain_tree_verified);
        ensure!(cloud::file_id(&root)?==root_id);
        for (file,id,_) in &files{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        lease.verify()?;
        let complete=capture.is_ok();
        println!("PLUS_VISUAL_JSON:{}",serde_json::json!({"stage":"retired","generation":generation,
            "registry_absent":retired.registry_absent,"by_id_absent":retired.winrt_by_id_absent,
            "by_folder_absent":retired.winrt_by_folder_absent,"cf_absent":retired.cf_definitely_absent,
            "plain_tree":retired.plain_tree_verified,"content_unchanged":true,"capture_confirmed":complete}));
        capture?;
        ensure!(files.len()==3);
        Ok(())
    }

    #[test]
    fn malformed_joint_id_or_wrong_value_never_acknowledges_even_stable_readback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        set_policy(state.path(), 1)?;
        let mut publisher = JointWorkspacePublisher::open_owned_queue(root.path(), state.path())?;
        let all = [(1, 202), (2, 233), (3, 241), (4, 242), (5, 243), (6, 244)];
        assert!(matches_joint_readback(&fake_readback(&all), &all));
        assert!(matches_joint_readback(&fake_readback(&[(1, 231), (2, 232)]), &[(1, 231), (2, 232)]));
        for (name, is_dir) in [("raw-id", false), ("wrong-value", true), ("healthy", false)] {
            let path = root.path().join(name);
            if is_dir { fs::create_dir(&path)?; } else { fs::write(&path, b"sample")?; }
            let acked = publisher.publish_with(root.path(), state.path(), "epoch", name, "v1", false,
                &JointBadgeEvidence::KnownAbsent, |_, _, _, observed_dir, icons| {
                    assert_eq!(observed_dir, is_dir);
                    let mut states = fake_readback(icons);
                    match name {
                        "raw-id" => states[0].id_raw = "1garbage".into(),
                        "wrong-value" => states[0].value = joint_property_value(1, 231).unwrap().into(),
                        _ => {}
                    }
                    Ok(states)
                })?;
            assert_eq!(acked, name == "healthy");
            if name != "healthy" {
                assert!(!publisher.publish_with(root.path(), state.path(), "epoch", name, "v1", false,
                    &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| panic!("retried uncertain write"))?);
            }
        }
        drop(publisher);
        let db = rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let pending: i64 = db.query_row(
            "SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=1 AND ack IS NULL AND receipt IS NULL",
            [], |r| r.get(0))?;
        assert_eq!(pending, 2);
        Ok(())
    }

    #[test]
    fn changed_final_readback_keeps_file_and_directory_attempts_uncertain() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        fs::write(root.path().join("file"), b"sample")?;
        fs::create_dir(root.path().join("folder"))?;
        set_policy(state.path(), 1)?;
        let mut publisher = JointWorkspacePublisher::open_owned_queue(root.path(), state.path())?;
        for (name, expected_dir) in [("file", false), ("folder", true)] {
            let observed = std::cell::RefCell::new(Vec::new());
            let checks = std::cell::Cell::new(0);
            assert!(!publisher.publish_with_live_readback(root.path(), state.path(), "epoch", name, "v1", false,
                &JointBadgeEvidence::KnownAbsent,
                |_, _, _, is_dir, icons| {
                    assert_eq!(is_dir, expected_dir);
                    let states = fake_readback(icons);
                    observed.replace(states.clone());
                    Ok(states)
                }, |_| {
                    let n = checks.get() + 1;
                    checks.set(n);
                    let mut states = observed.borrow().clone();
                    if n == 3 {
                        // Same icon ID, different full resource reference.
                        states[0].icon_reference = "replacement,-202".into();
                    }
                    Ok(states)
                })?);
            assert_eq!(checks.get(), 3);
            assert!(!publisher.publish_with(root.path(), state.path(), "epoch", name, "v1", false,
                &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| panic!("retried uncertain write"))?);
        }
        drop(publisher);
        let db = rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let pending: i64 = db.query_row(
            "SELECT count(*) FROM explorer_joint_policy_item_v1 WHERE attempt=1 AND ack IS NULL AND receipt IS NULL",
            [], |r| r.get(0))?;
        assert_eq!(pending, 2);
        Ok(())
    }

    #[test]
    fn selected_directory_admission_bridge_gates_v2_queue_fixture() -> Result<()> {
        use crate::{allow_roots::Selection, clientdb, model::Entry,
            explorer_native_selection_admission_model::fixture_directory_feedback};
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        let transit = root.path().join("parent");
        let admitted = transit.join("selected");
        let stable = admitted.join("stable");
        let changed = admitted.join("changed");
        fs::create_dir_all(&stable)?;
        fs::create_dir_all(&changed)?;
        let physical = |p: &Path| -> Result<(u64,u64)> {
            ensure!(fs::symlink_metadata(p)?.is_dir(), "fixture directory missing");
            split_hex_identity(&super::super::file_id(p)?).context("fixture physical identity")
        };
        let root_id = physical(root.path())?;
        let transit_id = physical(&transit)?;
        let admitted_id = physical(&admitted)?;
        let index = rusqlite::Connection::open_in_memory()?;
        index.execute_batch("CREATE TABLE client_entries(scope INTEGER,path TEXT,entry TEXT,PRIMARY KEY(scope,path));")?;
        for (name,path) in [("parent/selected",&admitted),("parent/selected/stable",&stable),
                            ("parent/selected/changed",&changed)] {
            let entry=Entry{object_id:format!("fixture:{name}"),revision:7,
                file_key:super::super::file_id(path)?,..Entry::directory()};
            index.execute("INSERT INTO client_entries VALUES(0,?1,?2)",rusqlite::params![name,serde_json::to_string(&entry.wire())?])?;
            index.execute("INSERT INTO client_entries VALUES(2,?1,?2)",rusqlite::params![name,serde_json::to_string(&entry)?])?;
        }
        let selection=Selection::Only(vec!["parent/selected".into()]).checked().map_err(|e|anyhow::anyhow!("{e:?}"))?;
        let original_parent=clientdb::entry(&index,0,"parent/selected")?;
        let generation=std::cell::Cell::new(10u64);
        let allowed=|name:&str|->Result<bool>{
            let committed=clientdb::entry(&index,0,name)?;
            let local=clientdb::entry(&index,2,name)?;
            let parent=clientdb::entry(&index,0,"parent/selected")?;
            let local_parent=clientdb::entry(&index,2,"parent/selected")?;
            let typed_parent=parent.kind=="dir"&&parent==local_parent.wire()
                &&local_parent.file_key==super::super::file_id(&admitted)?;
            let actual=physical(&root.path().join(name))?;
            let parents=[("parent",physical(&transit)?,transit_id,None,None),
                ("parent/selected",physical(&admitted)?,admitted_id,typed_parent.then_some(&parent),Some(&original_parent))];
            let ancestors=if name=="parent" {&parents[..0]}else{&parents[..]};
            // Deliberately feed the actual missing rows for the transit parent.
            Ok(fixture_directory_feedback(root_id,actual,name,&selection,&committed,&local,
                generation.get(),10,ancestors))
        };
        set_policy(state.path(),1)?;
        let mut publisher=JointWorkspacePublisher::open_owned_queue(root.path(),state.path())?;
        let counters=||->Result<(i64,i64,i64)>{
            let db=rusqlite::Connection::open_with_flags(state.path().join(EXPLORER_JOINT_QUEUE_DB),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(db.query_row("SELECT count(*),coalesce(sum(attempt),0),count(ack) FROM explorer_joint_policy_item_v1",
                [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)
        };
        // No API dispatch or durable row for TransitOnly, missing typed parent
        // or a changed catalog generation. This is a fixture gate, not COM.
        let publish_case=|publisher:&mut JointWorkspacePublisher,name:&str,drift:bool|->Result<bool>{
            if !allowed(name)?{return Ok(false)}
            let observed=std::cell::RefCell::new(Vec::new());
            let readbacks=std::cell::Cell::new(0);
            let committed=clientdb::entry(&index,0,name)?;
            let source=serde_json::to_string(&committed)?;
            let acked=publisher.publish_with_live_readback(root.path(),state.path(),"fixture-epoch",name,&source,
                false,&JointBadgeEvidence::KnownAbsent,
                |_,_,item_id,is_dir,icons|{
                    assert!(allowed(name)?&&is_dir);
                    assert_eq!(item_id,physical(&root.path().join(name))?);
                    assert_eq!(icons.first(),Some(&(1,202)));
                    assert!(icons.iter().all(|&(id,_)|(1..=6).contains(&id)));
                    let fake=fake_readback(icons);
                    observed.replace(fake.clone());
                    Ok(fake)
                }, |_|{
                    let n=readbacks.get()+1;readbacks.set(n);
                    if drift&&n==3 {generation.set(11);}
                    ensure!(allowed(name)?,"fixture scope generation drift");
                    Ok(observed.borrow().clone())
                })?;
            assert_eq!(acked,!drift);
            assert_eq!(readbacks.get(),3);
            Ok(acked)
        };
        assert!(!publish_case(&mut publisher,"parent",false)?);
        let saved=clientdb::entry(&index,0,"parent/selected")?;
        assert_eq!(index.execute("DELETE FROM client_entries WHERE scope=0 AND path='parent/selected'",[])?,1);
        assert!(!publish_case(&mut publisher,"parent/selected/stable",false)?);
        index.execute("INSERT INTO client_entries VALUES(0,'parent/selected',?1)",[serde_json::to_string(&saved)?])?;
        let prior_local=clientdb::entry(&index,2,"parent/selected")?;
        let foreign=Entry{object_id:"different-parent".into(),..prior_local.clone()};
        index.execute("UPDATE client_entries SET entry=?1 WHERE scope=0 AND path='parent/selected'",[serde_json::to_string(&foreign.wire())?])?;
        index.execute("UPDATE client_entries SET entry=?1 WHERE scope=2 AND path='parent/selected'",[serde_json::to_string(&foreign)?])?;
        assert!(!publish_case(&mut publisher,"parent/selected/stable",false)?);
        index.execute("UPDATE client_entries SET entry=?1 WHERE scope=0 AND path='parent/selected'",[serde_json::to_string(&saved)?])?;
        index.execute("UPDATE client_entries SET entry=?1 WHERE scope=2 AND path='parent/selected'",[serde_json::to_string(&prior_local)?])?;
        generation.set(11);
        assert!(!publish_case(&mut publisher,"parent/selected/stable",false)?);
        generation.set(10);
        assert_eq!(counters()?,(0,0,0));
        assert!(publish_case(&mut publisher,"parent/selected/stable",false)?);
        assert!(!publish_case(&mut publisher,"parent/selected/changed",true)?);
        generation.set(10);
        assert_eq!(counters()?,(2,1,1));
        Ok(())
    }

    #[test]
    fn policy_change_during_publication_never_acknowledges_stale_readback() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        fs::write(root.path().join("file"), b"sample")?;
        set_policy(state.path(), 1)?;
        let open = || JointWorkspacePublisher::open_owned_queue(root.path(), state.path());
        let mut publisher = open()?;
        assert!(!publisher.publish_with(root.path(), state.path(), "epoch", "file", "v1", false,
            &JointBadgeEvidence::KnownAbsent, |_, _, _, _, icons| {
                set_policy(state.path(), 2)?;
                Ok(fake_readback(icons))
            })?);
        drop(publisher);
        assert!(!open()?.publish_with(root.path(), state.path(), "epoch", "file", "v1", false,
            &JointBadgeEvidence::KnownAbsent, |_, _, _, _, _| panic!("retried uncertain write"))?);
        Ok(())
    }
}
