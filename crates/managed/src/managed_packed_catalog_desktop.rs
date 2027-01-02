//! Production marker2 Data Pack Desktop workspace owner, separate persistent
//! control observation boundary, exact prior census, multi-generation grouping,
//! sibling-relocated replacement, namespace rename/move, recoverable delete
//! HOLD, tombstone history/restore, and P2 live layout proof.
//!
//! Never reuses legacy V1 `sync.request` / `pause.request` / `stop.request` or
//! V1 `ManagedLocalRepository`. Never writes a 1-record pack or falls back to
//! Raw upload for singletons. Never physically deletes immutable packs.
use super::*;
use super::cli::{open_resident_source, resident, ResidentSource};
use cloudsync_formats::repository_key_codec::{pack_binding, DataPackKeySuite, KeySuite, PublicParameters};
use std::os::windows::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DESKTOP_PUBLIC: &str = "packed-profile-public.json";
const DESKTOP_SEALED: &str = "packed-desktop-profile-sealed";
const DESKTOP_STATE_LOCK: &str = "packed-state.lock";
const DESKTOP_PROFILE_DOMAIN: &str = "packed-marker2-desktop-profile-v1";
const DESKTOP_CATALOG_DOMAIN: &str = "packed-marker2-desktop-catalog-v1";
const DESKTOP_INTENT_DOMAIN: &str = "packed-marker2-desktop-intent-v1";
const DESKTOP_BASELINE_DOMAIN: &str = "packed-marker2-desktop-baseline-v1";
const CTRL_SCOPE_DOMAIN: &str = "packed-marker2-desktop-ctrl-scope-v1";
const CTRL_EVENT_DOMAIN: &str = "packed-marker2-desktop-ctrl-event-v1";
const CTRL_INTENT_DOMAIN: &str = "packed-marker2-desktop-ctrl-intent-v1";
const CTRL_OBS_DOMAIN: &str = "packed-marker2-desktop-ctrl-obs-v1";
const CTRL_LOCK_BYTES: &[u8] = b"CS-packed-marker2-ctrl-lock-v1\n";
const DAEMON_LOCK_BYTES: &[u8] = b"CS-packed-marker2-daemon-owner-v1\n";
const MAX_CTRL_EVENTS: u64 = 4096;
const MAX_PASS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WORKSPACE_FILES: usize = 256;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_id() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("marker2 desktop random unavailable: {e}"))?;
    ensure!(b != [0; 32], "marker2 desktop random zero");
    Ok(blake3::Hash::from_bytes(b).to_hex().to_string())
}

fn master_from_env() -> Result<zeroize::Zeroizing<String>> {
    let m = zeroize::Zeroizing::new(
        std::env::var("CLOUDSYNC_MANAGED_MASTER")
            .map_err(|_| anyhow::anyhow!("marker2 shared master required"))?,
    );
    std::env::remove_var("CLOUDSYNC_MANAGED_MASTER");
    ensure!(!m.is_empty() && m.len() <= 1024, "invalid marker2 shared master");
    Ok(m)
}

fn disjoint(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 240
        && valid_path(s)
        && !s.contains('/')
        && !s.contains('\\')
        && !s.to_ascii_lowercase().starts_with(".cloudsync")
        && !cloudsync_base::local_apply_contract::reserved(s)
}

fn split_folder_leaf(rel: &str) -> Result<(&str, &str)> {
    let (folder, leaf) = rel
        .split_once('/')
        .context("marker2 desktop path must be <folder>/<file>")?;
    ensure!(
        valid_segment(folder) && valid_segment(leaf) && !leaf.contains('/'),
        "marker2 desktop invalid <folder>/<file> path: {rel}"
    );
    Ok((folder, leaf))
}

fn read_immutable_profile_shared(path: &Path) -> Result<(String, Vec<u8>)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
    security::ordinary(path, false)?;
    security::local_ntfs(path)?;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let id = security::locked_id(&f)?;
    security::locked_path_matches(&f, path)?;
    security::private_file_locked(&f)?;
    let len = f.metadata()?.len();
    ensure!(len > 0 && len <= CAP as u64, "marker2 desktop profile extent");
    let mut wire = Vec::new();
    (&mut f).take(CAP as u64 + 1).read_to_end(&mut wire)?;
    security::locked_path_matches(&f, path)?;
    ensure!(
        wire.len() as u64 == len && security::locked_id(&f)? == id,
        "marker2 desktop profile changed during read"
    );
    Ok((id, wire))
}

fn pinned(path: &Path) -> Result<(String, String)> {
    let (id, wire) = read_immutable_profile_shared(path)?;
    Ok((id, hash(&wire)))
}

fn write_replace_atomic(dir: &Path, final_name: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= CAP,
        "marker2 control metadata extent"
    );
    let tmp = dir.join(format!(".tmp-{final_name}-{}", &fresh_id()?[..16]));
    write_once(&tmp, bytes)?;
    let dst = dir.join(final_name);
    fs::rename(&tmp, &dst)?;
    let got = read_held(&dst)?;
    ensure!(got == bytes, "marker2 atomic replace readback differs");
    Ok(())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FolderRecipe {
    pub format: Format,
    pub encrypted: bool,
}

impl FolderRecipe {
    fn format_str(&self) -> &'static str {
        match self.format {
            Format::Raw => "raw",
            Format::Gzip => "gzip",
            Format::Zstd => "zstd",
        }
    }
    fn policy_revision(&self) -> u64 {
        let f = match self.format {
            Format::Raw => 1u64,
            Format::Gzip => 2u64,
            Format::Zstd => 3u64,
        };
        if self.encrypted { f + 10 } else { f }
    }
    fn recipe_digest(&self) -> String {
        hash(format!("CS/marker2-recipe/v1/{}/{}", self.format_str(), self.encrypted).as_bytes())
    }
}

pub fn parse_folder_rules(spec: Option<&str>) -> Result<BTreeMap<String, FolderRecipe>> {
    let mut out = BTreeMap::new();
    let Some(raw) = spec else { return Ok(out) };
    for item in raw
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (folder, rule) = item
            .split_once('=')
            .context("folder rule must be <Folder>=<raw|gzip|zstd>[+crypt|:enc|:plain]")?;
        let folder = folder.trim();
        ensure!(valid_segment(folder), "invalid folder name in rule: {folder}");
        ensure!(
            !out.keys().any(|k: &String| k.eq_ignore_ascii_case(folder)),
            "duplicate folder rule: {folder}"
        );
        let rule_lc = rule.trim().to_ascii_lowercase();
        let split_mod = rule_lc
            .split_once('+')
            .or_else(|| rule_lc.split_once(':'));
        let (fmt_part, encrypted) = match split_mod {
            Some((f, "crypt" | "encrypt" | "enc")) => (f.trim(), true),
            Some((f, "plain" | "raw" | "nocrypt")) => (f.trim(), false),
            Some((_, other)) => anyhow::bail!("unsupported folder rule modifier: {other}"),
            None => (rule_lc.as_str(), false),
        };
        let format = match fmt_part {
            "raw" => Format::Raw,
            "gzip" => Format::Gzip,
            "zstd" => Format::Zstd,
            other => anyhow::bail!("unsupported folder compression rule: {other}"),
        };
        out.insert(folder.to_owned(), FolderRecipe { format, encrypted });
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DesktopPublic {
    schema: u32,
    repo_id: String,
    binding: Binding,
    parameters: PublicParameters,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DesktopProfile {
    schema: u32,
    public: DesktopPublic,
    public_file_id: String,
    state_id: String,
    state_lock_id: String,
    workspace_id: String,
    repository_id: String,
    control_root: PathBuf,
    control_root_id: String,
    workspace: PathBuf,
    state: PathBuf,
    repository: PathBuf,
    target_bytes: usize,
    default_recipe: FolderRecipe,
    folder_rules: BTreeMap<String, FolderRecipe>,
    initial_selection_digest: String,
}

impl DesktopProfile {
    fn recipe_for(&self, folder: &str) -> FolderRecipe {
        self.folder_rules
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(folder))
            .map(|(_, v)| *v)
            .unwrap_or(self.default_recipe)
    }
    fn mixed_encryption(&self) -> bool {
        self.folder_rules
            .values()
            .any(|r| r.encrypted != self.default_recipe.encrypted)
    }
}

enum AnyDataCodec {
    Uniform(DataPackKeySuite),
    Mixed(KeySuite),
}

impl AnyDataCodec {
    fn new(master: &str, profile: &DesktopProfile) -> Result<Self> {
        if profile.mixed_encryption() {
            Ok(Self::Mixed(KeySuite::new(
                master,
                &profile.public.parameters,
                &profile.public.binding,
            )?))
        } else {
            Ok(Self::Uniform(DataPackKeySuite::new(
                master,
                &profile.public.parameters,
                &profile.public.binding,
                profile.default_recipe.encrypted,
            )?))
        }
    }
}

impl RecordCodec for AnyDataCodec {
    fn authenticated(&self, d: Domain, v: u32) -> bool {
        match self {
            Self::Uniform(c) => c.authenticated(d, v),
            Self::Mixed(c) => d == Domain::Data && c.authenticated(d, v),
        }
    }
    fn seal(&self, i: &immutable_pack::Identity, b: &[u8]) -> Result<Vec<u8>> {
        ensure!(i.domain == Domain::Data, "marker2 desktop Data domain only");
        match self {
            Self::Uniform(c) => c.seal(i, b),
            Self::Mixed(c) => c.seal(i, b),
        }
    }
    fn open(&self, i: &immutable_pack::Identity, b: &[u8]) -> Result<Vec<u8>> {
        ensure!(i.domain == Domain::Data, "marker2 desktop Data domain only");
        match self {
            Self::Uniform(c) => c.open(i, b),
            Self::Mixed(c) => c.open(i, b),
        }
    }
    fn authenticated_index(&self, cl: &immutable_pack::PackClass) -> bool {
        cl.domain == Domain::Data
            && match self {
                Self::Uniform(c) => c.authenticated_index(cl),
                Self::Mixed(c) => c.authenticated_index(cl),
            }
    }
    fn seal_footer(&self, cl: &immutable_pack::PackClass, b: &[u8]) -> Result<Vec<u8>> {
        ensure!(cl.domain == Domain::Data, "marker2 desktop Data footer only");
        match self {
            Self::Uniform(c) => c.seal_footer(cl, b),
            Self::Mixed(c) => c.seal_footer(cl, b),
        }
    }
    fn open_footer(&self, cl: &immutable_pack::PackClass, b: &[u8]) -> Result<Vec<u8>> {
        ensure!(cl.domain == Domain::Data, "marker2 desktop Data footer only");
        match self {
            Self::Uniform(c) => c.open_footer(cl, b),
            Self::Mixed(c) => c.open_footer(cl, b),
        }
    }
    fn authenticated_manifest(&self) -> bool {
        true
    }
    fn seal_manifest(&self, m: &Manifest) -> Result<Vec<u8>> {
        match self {
            Self::Uniform(c) => c.seal_manifest(m),
            Self::Mixed(c) => c.seal_manifest(m),
        }
    }
    fn open_manifest(&self, b: &[u8], g: u64) -> Result<Manifest> {
        match self {
            Self::Uniform(c) => c.open_manifest(b, g),
            Self::Mixed(c) => c.open_manifest(b, g),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveRecord {
    pub logical_id: String,
    pub live_path: String,
    pub folder: String,
    pub recipe: FolderRecipe,
    pub source: SourceWitness,
    pub anchor: PackedDataAnchorSuccessor,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TombstoneRecord {
    pub logical_id: String,
    pub last_live_path: String,
    pub folder: String,
    pub recipe: FolderRecipe,
    pub prior_source: SourceWitness,
    pub prior_anchor: PackedDataAnchorSuccessor,
    pub deleted_generation: u64,
    pub reason: String,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DesktopIntent {
    schema: u32,
    repo_id: String,
    binding_id: String,
    owner_incarnation: String,
    proposal: String,
    expected_catalog: u64,
    prior_catalog_digest: String,
    prior_baseline_digest: String,
    prior_pack_generation: u64,
    expected_pack_generation: u64,
    action_summary: String,
    live_entries: BTreeMap<String, LiveRecord>,
    tombstones: BTreeMap<String, TombstoneRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DesktopCatalog {
    schema: u32,
    repo_id: String,
    binding_id: String,
    generation: u64,
    pack_manifest_generation: u64,
    proposal: String,
    intent_digest: String,
    prior_catalog_digest: String,
    prior_baseline_digest: String,
    live_entries: BTreeMap<String, LiveRecord>,
    tombstones: BTreeMap<String, TombstoneRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DesktopBaseline {
    schema: u32,
    generation: u64,
    proposal: String,
    intent_digest: String,
    catalog_digest: String,
    sources: Vec<SourceWitness>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingSingletonView {
    pub path: String,
    pub folder: String,
    pub physical_id: String,
    pub bytes: u64,
    pub digest: String,
    pub compression: String,
    pub encrypted: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceIssue {
    SameNameNewFileIdConflict {
        path: String,
        logical_id: String,
        expected_physical_id: String,
        observed_physical_id: String,
        observed_bytes: u64,
        observed_digest: String,
    },
    MissingSourceDeleteHold {
        path: String,
        logical_id: String,
        expected_physical_id: String,
        bytes: u64,
        digest: String,
        pack_id: String,
    },
    CrossScopeMovePending {
        logical_id: String,
        old_path: String,
        new_path: String,
        old_folder: String,
        new_folder: String,
        old_compression: String,
        old_encrypted: bool,
        new_compression: String,
        new_encrypted: bool,
        bytes: u64,
        digest: String,
        content_modified: bool,
    },
    RenamedWithModifiedContentHold {
        logical_id: String,
        old_path: String,
        new_path: String,
        physical_id: String,
    },
    ReplacementWaitingSibling {
        path: String,
        logical_id: String,
        folder: String,
        bytes: u64,
    },
    RetainedAttemptHold {
        detail: String,
        catalog_generation: u64,
        pack_generation: u64,
    },
}

// Separate persistent control observation boundary (.cloudsync-m2-ctrl-<hash>).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    Enable,
    Claim,
    Wake,
    Pause,
    ObservePause,
    Resume,
    Stop,
    ObserveStop,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlPhase {
    Ready,
    Running,
    PauseRequested,
    Paused,
    StopRequested,
    Stopped,
}

impl ControlPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Running => "running",
            Self::PauseRequested => "pause_requested",
            Self::Paused => "paused",
            Self::StopRequested => "stop_requested",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ControlScope {
    schema: u32,
    control_id: String,
    control_root_id: String,
    state_id: String,
    workspace_id: String,
    repository_id: String,
    public_id: String,
    profile_id: String,
    profile_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ControlEvent {
    schema: u32,
    control_id: String,
    epoch: u64,
    sequence: u64,
    previous_digest: String,
    kind: ControlKind,
    claim: Option<String>,
    timestamp_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ControlEventIntent {
    schema: u32,
    sequence: u64,
    kind: ControlKind,
    event_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ControlObservation {
    schema: u32,
    control_id: String,
    epoch: u64,
    sequence: u64,
    phase: ControlPhase,
    pause_confirmed: bool,
    sticky_stop: bool,
    wake_counter: u64,
    observed_wake_counter: u64,
    interval_ms: u64,
    last_wake_at_ms: Option<u64>,
    next_wake_at_ms: Option<u64>,
    active_claim: Option<String>,
    active_pid: Option<u32>,
    last_pass_status: String,
    catalog_generation: u64,
    pack_manifest_generation: u64,
    catalog_seal_digest: Option<String>,
    baseline_seal_digest: Option<String>,
    pack_count: usize,
    live_files: usize,
    pending_singletons: Vec<PendingSingletonView>,
    issues: Vec<WorkspaceIssue>,
    tombstone_count: usize,
}

fn fixed_control_root(state: &Path, state_id: &str) -> Result<PathBuf> {
    let parent = state.parent().context("marker2 state parent missing")?;
    let parent = security::existing_dir(parent)?;
    let tag = hash(format!("CS/marker2/desktop-control/v1/{state_id}").as_bytes());
    Ok(parent.join(format!(".cloudsync-m2-ctrl-{}", &tag[..32])))
}

fn ctrl_event_name(seq: u64) -> String {
    format!("event-{seq:020}.sealed")
}
fn ctrl_intent_name(seq: u64) -> String {
    format!("intent-{seq:020}.sealed")
}

struct ControlBoundary<'a> {
    key: &'a CatalogKey,
    root: PathBuf,
    _lease: RootLease,
    _lock: File,
    scope: ControlScope,
}

impl<'a> ControlBoundary<'a> {
    fn initialize(
        key: &'a CatalogKey,
        root: &Path,
        state_id: &str,
        workspace_id: &str,
        repository_id: &str,
        public_id: &str,
        profile_id: &str,
        profile_digest: &str,
        interval_ms: u64,
    ) -> Result<()> {
        let root = security::new_path(root)?;
        security::create_private(&root)?;
        let lease = RootLease::open(&root)?;
        security::create_private(&root.join("events"))?;
        security::create_private(&root.join("intents"))?;
        write_once(&root.join("control.lock"), CTRL_LOCK_BYTES)?;
        write_once(&root.join("daemon-owner.lock"), DAEMON_LOCK_BYTES)?;
        let root_id = security::identity(&root, true)?;
        let control_id = fresh_id()?;
        let scope = ControlScope {
            schema: 1,
            control_id: control_id.clone(),
            control_root_id: root_id,
            state_id: state_id.to_owned(),
            workspace_id: workspace_id.to_owned(),
            repository_id: repository_id.to_owned(),
            public_id: public_id.to_owned(),
            profile_id: profile_id.to_owned(),
            profile_digest: profile_digest.to_owned(),
        };
        write_once(
            &root.join("control-scope.sealed"),
            &key.seal(CTRL_SCOPE_DOMAIN, "1", &scope)?,
        )?;
        let obs = ControlObservation {
            schema: 1,
            control_id,
            epoch: 0,
            sequence: 0,
            phase: ControlPhase::Ready,
            pause_confirmed: false,
            sticky_stop: false,
            wake_counter: 0,
            observed_wake_counter: 0,
            interval_ms: interval_ms.clamp(1000, 3_600_000),
            last_wake_at_ms: None,
            next_wake_at_ms: None,
            active_claim: None,
            active_pid: None,
            last_pass_status: "initialized_idle".to_owned(),
            catalog_generation: 0,
            pack_manifest_generation: 0,
            catalog_seal_digest: None,
            baseline_seal_digest: None,
            pack_count: 0,
            live_files: 0,
            pending_singletons: Vec::new(),
            issues: Vec::new(),
            tombstone_count: 0,
        };
        write_replace_atomic(
            &root,
            "observation.sealed",
            &key.seal(CTRL_OBS_DOMAIN, "current", &obs)?,
        )?;
        lease.verify()?;
        Ok(())
    }

    fn open(
        key: &'a CatalogKey,
        root: &Path,
        expected_state_id: &str,
        expected_workspace_id: &str,
        expected_repo_id: &str,
        expected_public_id: &str,
        expected_profile_id: &str,
        expected_profile_digest: &str,
    ) -> Result<Self> {
        let root = security::existing_dir(root)?;
        let lease = RootLease::open(&root)?;
        let lock_path = root.join("control.lock");
        let mut lock = {
            let mut tries = 0u32;
            loop {
                match security::existing_exclusive_lock(&lock_path) {
                    Ok(f) => break f,
                    Err(e) if tries < 80 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(25));
                        if tries == 80 {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        security::private_file_locked(&lock)?;
        let mut mark = Vec::new();
        (&mut lock)
            .take(CTRL_LOCK_BYTES.len() as u64 + 1)
            .read_to_end(&mut mark)?;
        ensure!(mark == CTRL_LOCK_BYTES, "marker2 control lock marker invalid");
        let scope_wire = read_held(&root.join("control-scope.sealed"))?;
        let scope: ControlScope = key.open(CTRL_SCOPE_DOMAIN, "1", &scope_wire)?;
        let root_id = security::identity(&root, true)?;
        ensure!(
            scope.schema == 1
                && scope.control_root_id == root_id
                && scope.state_id == expected_state_id
                && scope.workspace_id == expected_workspace_id
                && scope.repository_id == expected_repo_id
                && scope.public_id == expected_public_id
                && scope.profile_id == expected_profile_id
                && scope.profile_digest == expected_profile_digest,
            "marker2 persistent control boundary identity mismatch"
        );
        lease.verify()?;
        Ok(Self {
            key,
            root,
            _lease: lease,
            _lock: lock,
            scope,
        })
    }

    fn daemon_alive(&self) -> bool {
        let daemon_lock = self.root.join("daemon-owner.lock");
        security::existing_exclusive_lock(&daemon_lock).is_err()
    }

    fn verify_ledger_and_observation(&self) -> Result<(ControlObservation, String)> {
        let obs_wire = read_held(&self.root.join("observation.sealed"))?;
        let mut obs: ControlObservation = self.key.open(CTRL_OBS_DOMAIN, "current", &obs_wire)?;
        ensure!(
            obs.schema == 1 && obs.control_id == self.scope.control_id,
            "marker2 control observation scope invalid"
        );
        let events_dir = self.root.join("events");
        let intents_dir = self.root.join("intents");
        let mut prev_digest = hash(self.scope.control_id.as_bytes());
        let mut seq = 0u64;
        loop {
            let next_seq = seq + 1;
            let ep = events_dir.join(ctrl_event_name(next_seq));
            let ip = intents_dir.join(ctrl_intent_name(next_seq));
            let has_e = fs::symlink_metadata(&ep).is_ok();
            let has_i = fs::symlink_metadata(&ip).is_ok();
            if !has_e && !has_i {
                break;
            }
            ensure!(
                has_e && has_i,
                "marker2 control ledger incomplete intent/event at seq {next_seq}; inspect, no replay"
            );
            let e_wire = read_held(&ep)?;
            let i_wire = read_held(&ip)?;
            let ev: ControlEvent =
                self.key
                    .open(CTRL_EVENT_DOMAIN, &next_seq.to_string(), &e_wire)?;
            let it: ControlEventIntent =
                self.key
                    .open(CTRL_INTENT_DOMAIN, &next_seq.to_string(), &i_wire)?;
            let d = hash(&e_wire);
            ensure!(
                ev.schema == 1
                    && ev.control_id == self.scope.control_id
                    && ev.sequence == next_seq
                    && ev.previous_digest == prev_digest
                    && it.schema == 1
                    && it.sequence == next_seq
                    && it.kind == ev.kind
                    && it.event_digest == d,
                "marker2 control ledger chain broken at seq {next_seq}"
            );
            prev_digest = d;
            seq = next_seq;
        }
        ensure!(
            obs.sequence == seq,
            "marker2 control observation sequence drift ({} vs {})",
            obs.sequence,
            seq
        );
        if !self.daemon_alive() {
            obs.active_pid = None;
            obs.active_claim = None;
        }
        Ok((obs, prev_digest))
    }

    fn append_event(
        &self,
        mut obs: ControlObservation,
        prev_digest: &str,
        kind: ControlKind,
        claim: Option<String>,
    ) -> Result<(ControlObservation, String)> {
        let next_seq = obs
            .sequence
            .checked_add(1)
            .context("marker2 control sequence overflow")?;
        ensure!(
            next_seq <= MAX_CTRL_EVENTS,
            "marker2 control event budget exhausted"
        );
        if kind == ControlKind::Enable {
            obs.epoch = obs.epoch.checked_add(1).context("epoch overflow")?;
        }
        let now = now_ms();
        match kind {
            ControlKind::Enable => {
                obs.phase = ControlPhase::Running;
                obs.pause_confirmed = false;
                obs.sticky_stop = false;
                obs.wake_counter = obs.wake_counter.saturating_add(1);
                obs.next_wake_at_ms = Some(now);
            }
            ControlKind::Claim => {
                ensure!(
                    !obs.sticky_stop && obs.phase != ControlPhase::Stopped && obs.phase != ControlPhase::StopRequested,
                    "marker2 stopped task cannot be implicitly claimed"
                );
                if obs.phase == ControlPhase::Ready {
                    obs.epoch = obs.epoch.max(1);
                    obs.phase = ControlPhase::Running;
                }
                obs.active_claim = claim.clone();
                obs.active_pid = Some(std::process::id());
                if obs.phase == ControlPhase::Running && obs.next_wake_at_ms.is_none() {
                    obs.next_wake_at_ms = Some(now);
                }
            }
            ControlKind::Wake => {
                ensure!(
                    !obs.sticky_stop && !matches!(obs.phase, ControlPhase::Stopped | ControlPhase::StopRequested),
                    "marker2 task is stopped; explicit enable required, no wake from stopped"
                );
                ensure!(
                    !matches!(obs.phase, ControlPhase::Paused | ControlPhase::PauseRequested),
                    "marker2 task is paused; resume before wake"
                );
                obs.phase = ControlPhase::Running;
                obs.wake_counter = obs.wake_counter.saturating_add(1);
                obs.next_wake_at_ms = Some(now);
            }
            ControlKind::Pause => {
                ensure!(
                    !obs.sticky_stop && !matches!(obs.phase, ControlPhase::Stopped | ControlPhase::StopRequested),
                    "marker2 task is stopped; cannot pause stopped task"
                );
                obs.phase = ControlPhase::PauseRequested;
                obs.pause_confirmed = false;
                obs.next_wake_at_ms = None;
            }
            ControlKind::ObservePause => {
                obs.phase = ControlPhase::Paused;
                obs.pause_confirmed = true;
                obs.next_wake_at_ms = None;
            }
            ControlKind::Resume => {
                ensure!(
                    !obs.sticky_stop && !matches!(obs.phase, ControlPhase::Stopped | ControlPhase::StopRequested),
                    "marker2 stop is sticky; resume refused, explicit enable required"
                );
                ensure!(
                    matches!(obs.phase, ControlPhase::Paused | ControlPhase::PauseRequested),
                    "marker2 resume requires paused state"
                );
                obs.phase = ControlPhase::Running;
                obs.pause_confirmed = false;
                obs.wake_counter = obs.wake_counter.saturating_add(1);
                obs.next_wake_at_ms = Some(now);
            }
            ControlKind::Stop => {
                obs.phase = ControlPhase::StopRequested;
                obs.sticky_stop = true;
                obs.pause_confirmed = false;
                obs.next_wake_at_ms = None;
            }
            ControlKind::ObserveStop => {
                obs.phase = ControlPhase::Stopped;
                obs.sticky_stop = true;
                obs.pause_confirmed = false;
                obs.next_wake_at_ms = None;
                obs.active_claim = None;
                obs.active_pid = None;
            }
        }
        let ev = ControlEvent {
            schema: 1,
            control_id: self.scope.control_id.clone(),
            epoch: obs.epoch,
            sequence: next_seq,
            previous_digest: prev_digest.to_owned(),
            kind,
            claim,
            timestamp_ms: now,
        };
        let e_wire = self
            .key
            .seal(CTRL_EVENT_DOMAIN, &next_seq.to_string(), &ev)?;
        let e_digest = hash(&e_wire);
        let intent = ControlEventIntent {
            schema: 1,
            sequence: next_seq,
            kind,
            event_digest: e_digest.clone(),
        };
        let i_wire = self
            .key
            .seal(CTRL_INTENT_DOMAIN, &next_seq.to_string(), &intent)?;
        write_once(&self.root.join("intents").join(ctrl_intent_name(next_seq)), &i_wire)?;
        write_once(&self.root.join("events").join(ctrl_event_name(next_seq)), &e_wire)?;
        obs.sequence = next_seq;
        self.save_observation(&obs)?;
        Ok((obs, e_digest))
    }

    fn save_observation(&self, obs: &ControlObservation) -> Result<()> {
        write_replace_atomic(
            &self.root,
            "observation.sealed",
            &self.key.seal(CTRL_OBS_DOMAIN, "current", obs)?,
        )
    }
}

struct DesktopAuthority {
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
    profile: DesktopProfile,
    profile_digest: String,
    public_digest: String,
    leases: Vec<RootLease>,
    lock: File,
    lock_id: String,
}

impl DesktopAuthority {
    fn open(state:&Path,master:&str)->Result<(Self,CatalogKey)>{
        ensure!(cfg!(test),"registered CloudSync family route required");Self::open_bound(state,master,None)
    }
    fn open_bound(state: &Path, master: &str,family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>) -> Result<(Self,CatalogKey)> {
        if let Some(f)=&family{f.verify_layout_scope(&f.workspace().root,state,f.repository())?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
        let state = security::existing_dir(state)?;
        let state_lease = RootLease::open(&state)?;
        let lock_path = state.join(DESKTOP_STATE_LOCK);
        let mut lock = {
            let mut tries = 0u32;
            loop {
                match security::existing_exclusive_lock(&lock_path) {
                    Ok(f) => break f,
                    Err(e) if tries < 160 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(25));
                        if tries == 160 {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        security::private_file_locked(&lock)?;
        let lock_id = security::locked_id(&lock)?;
        let mut mark = Vec::new();
        (&mut lock)
            .take(LOCK_BYTES.len() as u64 + 1)
            .read_to_end(&mut mark)?;
        ensure!(mark == LOCK_BYTES, "marker2 desktop state lock marker invalid");
        let (pub_id, pub_wire) = read_immutable_profile_shared(&state.join(DESKTOP_PUBLIC))?;
        let public: DesktopPublic = serde_json::from_slice(&pub_wire)?;
        ensure!(
            public.schema == 1 && digest(&public.repo_id) && public.parameters.key_version == 1,
            "marker2 desktop public record invalid"
        );
        let key = CatalogKey::new(master, &public.parameters, &public.binding, &public.repo_id)?;
        let (prof_id, sealed) = read_immutable_profile_shared(&state.join(DESKTOP_SEALED))?;
        let profile: DesktopProfile = key.open(DESKTOP_PROFILE_DOMAIN, "1", &sealed)?;
        ensure!(
            profile.schema == 1
                && profile.public == public
                && profile.state == state
                && profile.public_file_id == pub_id
                && profile.state_lock_id == lock_id
                && PackBuilder::supports_target(Domain::Data, profile.target_bytes)
                && disjoint(&profile.workspace, &profile.state)
                && disjoint(&profile.workspace, &profile.repository)
                && disjoint(&profile.state, &profile.repository)
                && disjoint(&profile.control_root, &profile.workspace)
                && disjoint(&profile.control_root, &profile.state)
                && disjoint(&profile.control_root, &profile.repository),
            "marker2 desktop profile binding mismatch"
        );
        if let Some(f)=&family{f.verify_layout_scope(&profile.workspace,&profile.state,&profile.repository)?;}
        let ws_lease = RootLease::open(&profile.workspace)?;
        let repo_lease = RootLease::open(&profile.repository)?;
        let ctrl_lease = RootLease::open(&profile.control_root)?;
        ensure!(
            security::identity(&profile.workspace, true)? == profile.workspace_id
                && security::identity(&profile.state, true)? == profile.state_id
                && security::identity(&profile.repository, true)? == profile.repository_id
                && security::identity(&profile.control_root, true)? == profile.control_root_id,
            "marker2 desktop physical directory FileID changed"
        );
        let _ = prof_id;
        let auth = Self {
            family,profile,
            profile_digest: hash(&sealed),
            public_digest: hash(&pub_wire),
            leases: vec![state_lease, ws_lease, repo_lease, ctrl_lease],
            lock,
            lock_id,
        };
        auth.current()?;
        Ok((auth, key))
    }

    fn read_public_shared(state:&Path,master:&str)->Result<(DesktopPublic,CatalogKey,DesktopProfile,String,String,String)>{
        ensure!(cfg!(test),"registered CloudSync family route required");Self::read_public_bound(state,master,None)
    }
    fn read_public_bound(state: &Path, master: &str,family:Option<&crate::managed_local_profile::ManagedFamilyLease>) -> Result<(DesktopPublic, CatalogKey, DesktopProfile, String, String, String)> {
        if let Some(f)=family{f.verify_layout_scope(&f.workspace().root,state,f.repository())?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
        let state = security::existing_dir(state)?;
        let (pub_id, pub_wire) = read_immutable_profile_shared(&state.join(DESKTOP_PUBLIC))?;
        let public: DesktopPublic = serde_json::from_slice(&pub_wire)?;
        ensure!(
            public.schema == 1 && digest(&public.repo_id) && public.parameters.key_version == 1,
            "marker2 desktop public record invalid"
        );
        let key = CatalogKey::new(master, &public.parameters, &public.binding, &public.repo_id)?;
        let (prof_id, sealed) = read_immutable_profile_shared(&state.join(DESKTOP_SEALED))?;
        let profile: DesktopProfile = key.open(DESKTOP_PROFILE_DOMAIN, "1", &sealed)?;
        ensure!(
            profile.schema == 1
                && profile.public == public
                && profile.state == state
                && profile.public_file_id == pub_id
                && security::identity(&profile.workspace, true)? == profile.workspace_id
                && security::identity(&profile.state, true)? == profile.state_id
                && security::identity(&profile.repository, true)? == profile.repository_id
                && security::identity(&profile.control_root, true)? == profile.control_root_id,
            "marker2 desktop shared profile binding mismatch"
        );
        if let Some(f)=family{f.verify_layout_scope(&profile.workspace,&profile.state,&profile.repository)?;}
        Ok((public, key, profile, hash(&pub_wire), prof_id, hash(&sealed)))
    }

    fn current(&self) -> Result<()> {
        if let Some(f)=&self.family{f.verify_layout_scope(&self.profile.workspace,&self.profile.state,&self.profile.repository)?;}
        for l in &self.leases {
            l.verify()?;
        }
        for e in fs::read_dir(&self.profile.workspace)? {
            let e=e?;
            if self.family.as_ref().is_some_and(|f|e.path()==f.workspace().work){self.family.as_ref().unwrap().verify_owner()?;continue;}
            let name = e.file_name();
            let s = name.to_str().context("marker2 workspace entry non-utf8")?;
            ensure!(
                !s.to_ascii_lowercase().starts_with(".cloudsync"),
                "ordinary .cloudsync workspace marker detected; marker2 refuses ordinary/V1 workspace"
            );
        }
        security::private_file_locked(&self.lock)?;
        security::locked_path_matches(&self.lock, &self.profile.state.join(DESKTOP_STATE_LOCK))?;
        ensure!(
            security::locked_id(&self.lock)? == self.lock_id,
            "marker2 desktop state lock changed"
        );
        ensure!(
            pinned(&self.profile.state.join(DESKTOP_PUBLIC))?
                == (self.profile.public_file_id.clone(), self.public_digest.clone())
                && pinned(&self.profile.state.join(DESKTOP_SEALED))?.1 == self.profile_digest,
            "marker2 desktop sealed profile changed"
        );
        // Ensure zero legacy V1 request files exist in state/.
        for legacy in ["sync.request", "pause.request", "stop.request"] {
            ensure!(
                absent(&self.profile.state.join(legacy)).is_ok(),
                "legacy V1 request file {legacy} present in marker2 desktop state; refused"
            );
        }
        Ok(())
    }
}

impl Authority for DesktopAuthority {
    fn root(&self, b: &Binding, r: &str, p: &Path) -> bool {
        b == &self.profile.public.binding
            && r == self.profile.public.repo_id
            && p == self.profile.repository
            && self.current().is_ok()
    }
    fn local_atomic(&self, p: &Path) -> bool {
        p == self.profile.repository && self.current().is_ok()
    }
    fn all_packs(&self, b: &Binding) -> bool {
        b == &self.profile.public.binding && self.current().is_ok()
    }
    fn fresh_packed_data_catalog(&self, b: &Binding, r: &str, p: &Path) -> bool {
        self.root(b, r, p)
    }
    fn object(&self, b: &Binding, id: &str, path: &str) -> bool {
        b == &self.profile.public.binding
            && digest(id)
            && split_folder_leaf(path).is_ok()
            && self.current().is_ok()
    }
}

fn intent_path(repo: &Path, gen: u64) -> PathBuf {
    repo.join("proposals")
        .join(format!("desktop-intent-{gen:020}.sealed"))
}
fn baseline_path(repo: &Path, gen: u64) -> PathBuf {
    repo.join("proposals")
        .join(format!("desktop-baseline-{gen:020}.sealed"))
}

enum HeadInspection {
    EmptyGen0,
    CleanCommitted {
        catalog: DesktopCatalog,
        catalog_digest: String,
        baseline: DesktopBaseline,
        baseline_digest: String,
    },
    RetainedHold(WorkspaceIssue),
}

fn inspect_desktop_head(
    session: &FreshPackedCatalog<'_, DesktopAuthority>,
    key: &CatalogKey,
) -> Result<HeadInspection> {
    session.guard()?;
    let cat_dir = session.catalog_dir();
    let repo_root = &session.base.root;
    let latest_cat = repository::latest(&cat_dir)?;
    let latest_pack = session.base.latest_pack()?;

    // Check if an uncompleted intent-(latest_cat + 1) exists!
    let next_intent_file = intent_path(repo_root, latest_cat + 1);
    if fs::symlink_metadata(&next_intent_file).is_ok() {
        return Ok(HeadInspection::RetainedHold(
            WorkspaceIssue::RetainedAttemptHold {
                detail: format!(
                    "retained_intent_before_catalog_commit_gen_{}",
                    latest_cat + 1
                ),
                catalog_generation: latest_cat,
                pack_generation: latest_pack,
            },
        ));
    }

    if latest_cat == 0 {
        if latest_pack != 0 {
            return Ok(HeadInspection::RetainedHold(
                WorkspaceIssue::RetainedAttemptHold {
                    detail: "pack_generation_nonzero_without_catalog".to_owned(),
                    catalog_generation: 0,
                    pack_generation: latest_pack,
                },
            ));
        }
        return Ok(HeadInspection::EmptyGen0);
    }

    // Read committed catalog `latest_cat` and its matching intent & baseline.
    let i_wire = match read_held(&intent_path(repo_root, latest_cat)) {
        Ok(w) => w,
        Err(_) => {
            return Ok(HeadInspection::RetainedHold(
                WorkspaceIssue::RetainedAttemptHold {
                    detail: format!("missing_or_unreadable_intent_gen_{latest_cat}"),
                    catalog_generation: latest_cat,
                    pack_generation: latest_pack,
                },
            ))
        }
    };
    let intent: DesktopIntent =
        key.open(DESKTOP_INTENT_DOMAIN, &latest_cat.to_string(), &i_wire)?;
    let ih = hash(&i_wire);
    let c_wire = read_held(&repository::gen(&cat_dir, latest_cat))?;
    let cat: DesktopCatalog =
        key.open(DESKTOP_CATALOG_DOMAIN, &latest_cat.to_string(), &c_wire)?;
    let ch = hash(&c_wire);
    let manifest_seal = (latest_pack > 0)
        .then(|| session.base.read_manifest(latest_pack).map(|v| hash(&v)))
        .transpose()?;
    ensure!(
        cat.schema == 1
            && cat.generation == latest_cat
            && cat.repo_id == session.base.marker.repo_id
            && cat.binding_id == session.base.pack_binding()?
            && cat.intent_digest == ih
            && cat.proposal == intent.proposal
            && cat.pack_manifest_generation == latest_pack
            && cat.pack_manifest_generation == intent.expected_pack_generation
            && anchors_match_excluding_post_cas_seal(
                &cat.live_entries,
                &intent.live_entries,
                latest_pack,
                manifest_seal.as_deref()
            )
            && cat.tombstones == intent.tombstones,
        "marker2 desktop committed catalog disagrees with intent"
    );
    for (id, rec) in &cat.live_entries {
        rec.anchor.validate()?;
        ensure!(
            id == &rec.logical_id
                && rec.source.logical_id == *id
                && rec.source.path == rec.live_path
                && rec.anchor.entry.identity.logical_id == *id
                && rec.anchor.entry.identity.plain_digest == rec.source.digest
                && rec.anchor.entry.identity.plain_len == rec.source.bytes,
            "marker2 desktop live entry integrity mismatch"
        );
    }
    let bp = baseline_path(repo_root, latest_cat);
    if fs::symlink_metadata(&bp).is_err() {
        return Ok(HeadInspection::RetainedHold(
            WorkspaceIssue::RetainedAttemptHold {
                detail: format!("catalog_committed_baseline_unacknowledged_gen_{latest_cat}"),
                catalog_generation: latest_cat,
                pack_generation: latest_pack,
            },
        ));
    }
    let b_wire = read_held(&bp)?;
    let base: DesktopBaseline =
        key.open(DESKTOP_BASELINE_DOMAIN, &latest_cat.to_string(), &b_wire)?;
    let bh = hash(&b_wire);
    let expected_sources: Vec<SourceWitness> =
        cat.live_entries.values().map(|r| r.source.clone()).collect();
    ensure!(
        base.schema == 1
            && base.generation == latest_cat
            && base.proposal == cat.proposal
            && base.intent_digest == ih
            && base.catalog_digest == ch
            && base.sources == expected_sources,
        "marker2 desktop baseline disagrees with catalog"
    );
    Ok(HeadInspection::CleanCommitted {
        catalog: cat,
        catalog_digest: ch,
        baseline: base,
        baseline_digest: bh,
    })
}

struct ResidentObserved {
    rel_path: String,
    folder: String,
    folder_id: String,
    recipe: FolderRecipe,
    full_path: PathBuf,
    file: ResidentSource,
    physical_id: String,
    bytes: u64,
    digest: String,
}

impl ResidentObserved {
    fn read_verified_bytes(&self) -> Result<Vec<u8>> {
        self.recheck_meta()?;
        (&self.file).seek(SeekFrom::Start(0))?;
        let mut buf = Vec::new();
        (&self.file).take(self.bytes + 1).read_to_end(&mut buf)?;
        self.recheck_meta()?;
        ensure!(
            buf.len() as u64 == self.bytes && hash(&buf) == self.digest,
            "marker2 resident source content changed mid-pass: {}",
            self.rel_path
        );
        Ok(buf)
    }
    fn recheck_meta(&self) -> Result<()> {
        self.file.verify()?;
        security::locked_path_matches(&self.file, &self.full_path)?;
        let m = self.file.metadata()?;
        ensure!(
            resident(&m)
                && security::locked_id(&self.file)? == self.physical_id
                && m.len() == self.bytes,
            "marker2 resident source identity drifted: {}",
            self.rel_path
        );
        Ok(())
    }
}

fn scan_workspace_census(
    auth: &DesktopAuthority,
) -> Result<(Vec<ResidentObserved>, BTreeMap<String, String>)> {
    auth.current()?;let profile=&auth.profile;
    let mut observed = Vec::new();
    let mut folder_ids = BTreeMap::new();
    let mut seen_rel_ci = BTreeSet::new();
    let mut seen_phys = BTreeSet::new();

    let mut top_entries = Vec::new();
    for entry in fs::read_dir(&profile.workspace)? {
        let entry = entry?;
        if auth.family.as_ref().is_some_and(|f|entry.path()==f.workspace().work){auth.current()?;continue;}
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("marker2 non-utf8 workspace entry"))?;
        ensure!(
            !name.to_ascii_lowercase().starts_with(".cloudsync"),
            "marker2 workspace contains .cloudsync marker"
        );
        top_entries.push((name, entry.path()));
    }
    top_entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (folder, dir_path) in top_entries {
        let meta = fs::symlink_metadata(&dir_path)?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_attributes() & 0x400 == 0,
            "marker2 workspace reparse entry refused: {folder}"
        );
        if !meta.is_dir() {
            continue;
        }
        ensure!(
            valid_segment(&folder),
            "marker2 workspace invalid folder name: {folder}"
        );
        ensure!(
            dir_path.canonicalize()?.file_name() == Some(std::ffi::OsStr::new(&folder)),
            "marker2 folder spelling changed: {folder}"
        );
        let fid = security::identity(&dir_path, true)?;
        folder_ids.insert(folder.clone(), fid.clone());
        let recipe = profile.recipe_for(&folder);

        let mut leaves = Vec::new();
        for sub in fs::read_dir(&dir_path)? {
            let sub = sub?;
            let leaf = sub
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("marker2 non-utf8 leaf in {folder}"))?;
            ensure!(
                !leaf.to_ascii_lowercase().starts_with(".cloudsync"),
                "marker2 folder contains .cloudsync marker"
            );
            leaves.push((leaf, sub.path()));
        }
        leaves.sort_by(|a, b| a.0.cmp(&b.0));

        for (leaf, file_path) in leaves {
            let fmeta = fs::symlink_metadata(&file_path)?;
            ensure!(
                !fmeta.file_type().is_symlink() && fmeta.file_attributes() & 0x400 == 0,
                "marker2 reparse file refused: {folder}/{leaf}"
            );
            if fmeta.is_dir() {
                continue;
            }
            ensure!(
                valid_segment(&leaf),
                "marker2 invalid leaf name: {folder}/{leaf}"
            );
            ensure!(
                resident(&fmeta) && fmeta.len() <= immutable_pack::MAX_RECORD as u64,
                "marker2 file not resident or exceeds 8MiB small-file pack record bound: {folder}/{leaf}"
            );
            ensure!(
                file_path.canonicalize()?.file_name() == Some(std::ffi::OsStr::new(&leaf)),
                "marker2 leaf exact spelling changed: {folder}/{leaf}"
            );
            let mut f = open_resident_source(&file_path)?;
            let pid = security::locked_id(&f)?;
            let len = f.metadata()?.len();
            ensure!(
                len <= immutable_pack::MAX_RECORD as u64 && seen_phys.insert(pid.clone()),
                "marker2 hardlink alias or record bound exceeded: {folder}/{leaf}"
            );
            let mut data = Vec::new();
            (&mut f).take(len + 1).read_to_end(&mut data)?;
            security::locked_path_matches(&f, &file_path)?;
            ensure!(
                resident(&f.metadata()?)
                    && security::locked_id(&f)? == pid
                    && data.len() as u64 == len,
                "marker2 source changed during census: {folder}/{leaf}"
            );
            let rel_path = format!("{folder}/{leaf}");
            ensure!(
                seen_rel_ci.insert(rel_path.to_ascii_lowercase()),
                "marker2 case-folding path collision: {rel_path}"
            );
            observed.push(ResidentObserved {
                rel_path,
                folder: folder.clone(),
                folder_id: fid.clone(),
                recipe,
                full_path: file_path,
                file: f,
                physical_id: pid,
                bytes: len,
                digest: hash(&data),
            });
            ensure!(
                observed.len() <= MAX_WORKSPACE_FILES,
                "marker2 workspace census exceeds bounded file count"
            );
        }
    }
    Ok((observed, folder_ids))
}

pub fn desktop_capabilities() -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "managed_packed_marker2_desktop": true,
        "persistent_control_boundary": true,
        "targets_mib": [8, 16, 32],
        "compressions": ["raw", "gzip", "zstd"],
        "ordinary_v1_migration": false
    })
}

pub fn desktop_init_with_master(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    target_bytes: usize,
    default_format: Format,
    default_encrypted: bool,
    folder_rules_spec: Option<&str>,
    interval_ms: u64,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_init_bound(state,workspace,repository,target_bytes,default_format,default_encrypted,folder_rules_spec,interval_ms,execute,master,None)
}
fn desktop_init_bound(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    target_bytes: usize,
    default_format: Format,
    default_encrypted: bool,
    folder_rules_spec: Option<&str>,
    interval_ms: u64,
    execute: bool,
    master: &str,
    preflight:Option<crate::managed_local_profile::ManagedFamilyPreflight>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && PackBuilder::supports_target(Domain::Data, target_bytes),
        "marker2 desktop init requires --execute and 8/16/32 MiB target"
    );
    let folder_rules = parse_folder_rules(folder_rules_spec)?;
    let workspace = if preflight.is_some(){security::existing_dir(workspace)?}else if !workspace.exists(){
        let w=security::new_path(workspace)?;security::create_private(&w)?;w
    }else{security::existing_dir(workspace)?};
    let repository=security::new_path(repository)?;
    for e in fs::read_dir(&workspace)?{
        let name=e?.file_name().into_string().map_err(|_|anyhow::anyhow!("marker2 workspace entry non-utf8"))?;
        ensure!(!name.to_ascii_lowercase().starts_with(".cloudsync"),"existing sync workspace marker detected; choose a fresh marker2 workspace");
    }
    let repo_id = fresh_id()?;
    let binding = Binding::new("managed-local-packed", &repo_id, &repo_id)
        .map_err(|_| anyhow::anyhow!("marker2 desktop binding"))?;
    let public = DesktopPublic {
        schema: 1,
        repo_id: repo_id.clone(),
        binding: binding.clone(),
        parameters: PublicParameters::generate(1)?,
    };
    let key = CatalogKey::new(master, &public.parameters, &public.binding, &public.repo_id)?;

    let (state,family)=match preflight{
        Some(preflight)=>{
            let family=std::sync::Arc::new(preflight.open()?);
            let actual=family.create_layout()?;ensure!(actual==state,"marker2 registered layout differs");
            family.verify_layout_scope(&workspace,&actual,&repository)?;(actual,Some(family))
        },
        None=>{ensure!(cfg!(test),"registered CloudSync family route required");
            let s=if !state.exists(){let s=security::new_path(state)?;security::create_private(&s)?;s}else{security::existing_dir(state)?};
            (s,None)
        }
    };
    ensure!(fs::read_dir(&state)?.next().is_none(),"marker2 desktop state directory must be empty");
    ensure!(disjoint(&workspace,&state)&&disjoint(&workspace,&repository)&&disjoint(&state,&repository),"marker2 desktop workspace/state/repository paths overlap");
    let state_id = security::identity(&state, true)?;
    let control_root = fixed_control_root(&state, &state_id)?;
    ensure!(
        disjoint(&control_root, &workspace)
            && disjoint(&control_root, &state)
            && disjoint(&control_root, &repository),
        "marker2 control root overlaps workspace/state/repository"
    );
    absent(&control_root)?;

    write_once(&state.join(DESKTOP_STATE_LOCK), LOCK_BYTES)?;
    let mut lock = security::existing_exclusive_lock(&state.join(DESKTOP_STATE_LOCK))?;
    security::private_file_locked(&lock)?;
    let state_lock_id = security::locked_id(&lock)?;
    let mut mark = Vec::new();
    (&mut lock)
        .take(LOCK_BYTES.len() as u64 + 1)
        .read_to_end(&mut mark)?;
    ensure!(mark == LOCK_BYTES, "state lock readback invalid");

    // Initialize FORMAT=2 repository (strictly incompatible with V1 LocalManagedRepository::open).
    security::create_private(&repository)?;
    let repo_lease = RootLease::open(&repository)?;
    for child in CHILDREN.into_iter().chain(["stage"]) {
        security::create_private(&repository.join(child))?;
    }
    let marker = Marker {
        format: FORMAT,
        binding: binding.clone(),
        repo_id: repo_id.clone(),
    };
    write_once(
        &repository.join("repository.json"),
        &serde_json::to_vec(&marker)?,
    )?;
    write_once(&repository.join("packed-owner.lock"), LOCK_BYTES)?;
    repo_lease.verify()?;
    drop(repo_lease);

    let pub_wire = serde_json::to_vec(&public)?;
    write_once(&state.join(DESKTOP_PUBLIC), &pub_wire)?;
    let public_file_id = security::identity(&state.join(DESKTOP_PUBLIC), false)?;
    let public_digest = hash(&pub_wire);
    let workspace_id = security::identity(&workspace, true)?;
    let repository_id = security::identity(&repository, true)?;
    let initial_selection_digest = hash(
        format!(
            "CS/marker2-desktop-initial-selection/v1/{repo_id}/{workspace_id}/{target_bytes}"
        )
        .as_bytes(),
    );

    // Prepare control root ID by creating control directory after computing temp profile or pre-creating private control root.
    let temp_ctrl = security::new_path(&control_root)?;
    security::create_private(&temp_ctrl)?;
    let control_root_id = security::identity(&temp_ctrl, true)?;

    let default_recipe = FolderRecipe {
        format: default_format,
        encrypted: default_encrypted,
    };
    let profile = DesktopProfile {
        schema: 1,
        public: public.clone(),
        public_file_id: public_file_id.clone(),
        state_id: state_id.clone(),
        state_lock_id: state_lock_id.clone(),
        workspace_id: workspace_id.clone(),
        repository_id: repository_id.clone(),
        control_root: temp_ctrl.clone(),
        control_root_id: control_root_id.clone(),
        workspace: workspace.clone(),
        state: state.clone(),
        repository: repository.clone(),
        target_bytes,
        default_recipe,
        folder_rules,
        initial_selection_digest: initial_selection_digest.clone(),
    };
    let sealed = key.seal(DESKTOP_PROFILE_DOMAIN, "1", &profile)?;
    write_once(&state.join(DESKTOP_SEALED), &sealed)?;
    let profile_file_id = security::identity(&state.join(DESKTOP_SEALED), false)?;
    let profile_digest = hash(&sealed);

    // Finish control boundary files inside temp_ctrl.
    {
        let ctrl_lease = RootLease::open(&temp_ctrl)?;
        security::create_private(&temp_ctrl.join("events"))?;
        security::create_private(&temp_ctrl.join("intents"))?;
        write_once(&temp_ctrl.join("control.lock"), CTRL_LOCK_BYTES)?;
        write_once(&temp_ctrl.join("daemon-owner.lock"), DAEMON_LOCK_BYTES)?;
        let control_id = fresh_id()?;
        let scope = ControlScope {
            schema: 1,
            control_id: control_id.clone(),
            control_root_id: control_root_id.clone(),
            state_id: state_id.clone(),
            workspace_id: workspace_id.clone(),
            repository_id: repository_id.clone(),
            public_id: public_file_id.clone(),
            profile_id: profile_file_id.clone(),
            profile_digest: profile_digest.clone(),
        };
        write_once(
            &temp_ctrl.join("control-scope.sealed"),
            &key.seal(CTRL_SCOPE_DOMAIN, "1", &scope)?,
        )?;
        let obs = ControlObservation {
            schema: 1,
            control_id,
            epoch: 0,
            sequence: 0,
            phase: ControlPhase::Ready,
            pause_confirmed: false,
            sticky_stop: false,
            wake_counter: 0,
            observed_wake_counter: 0,
            interval_ms: interval_ms.clamp(1000, 3_600_000),
            last_wake_at_ms: None,
            next_wake_at_ms: None,
            active_claim: None,
            active_pid: None,
            last_pass_status: "initialized_idle".to_owned(),
            catalog_generation: 0,
            pack_manifest_generation: 0,
            catalog_seal_digest: None,
            baseline_seal_digest: None,
            pack_count: 0,
            live_files: 0,
            pending_singletons: Vec::new(),
            issues: Vec::new(),
            tombstone_count: 0,
        };
        write_replace_atomic(
            &temp_ctrl,
            "observation.sealed",
            &key.seal(CTRL_OBS_DOMAIN, "current", &obs)?,
        )?;
        ctrl_lease.verify()?;
    }

    drop(lock);
    // Verify clean open and control boundary before returning enrollment receipt.
    let (auth, key_reopened) = DesktopAuthority::open_bound(&state, master,family.clone())?;
    let session = FreshPackedCatalog::open(
        &auth.profile.repository,
        auth.profile.public.binding.clone(),
        &auth.profile.public.repo_id,
        &auth,
        &key_reopened,
    )?;
    ensure!(
        matches!(
            inspect_desktop_head(&session, &key_reopened)?,
            HeadInspection::EmptyGen0
        ),
        "marker2 desktop initial head not empty"
    );
    let _ = ControlBoundary::open(
        &key_reopened,
        &auth.profile.control_root,
        &auth.profile.state_id,
        &auth.profile.workspace_id,
        &auth.profile.repository_id,
        &auth.profile.public_file_id,
        &profile_file_id,
        &profile_digest,
    )?;

    Ok(serde_json::json!({
        "schema": 1,
        "mode": "marker2_enrollment_review",
        "status": "initialized_idle",
        "repository_id": repo_id,
        "binding_id": pack_binding(&binding)?,
        "workspace": auth.profile.workspace,
        "state": auth.profile.state,
        "repository": auth.profile.repository,
        "control_root": auth.profile.control_root,
        "workspace_file_id": workspace_id,
        "state_file_id": state_id,
        "repository_file_id": repository_id,
        "state_lock_file_id": state_lock_id,
        "public_file_id": public_file_id,
        "public_digest": public_digest,
        "profile_file_id": profile_file_id,
        "profile_digest": profile_digest,
        "selected_revision": 1,
        "selection_digest": initial_selection_digest,
        "target_bytes": target_bytes,
        "compression": default_recipe.format_str(),
        "content_crypt": default_encrypted,
        "interval_ms": interval_ms.clamp(1000, 3_600_000),
        "ordinary_v1_activated": false,
        "credential_returned": false,
        "enrollment_written": false
    }))
}

fn format_status_json(
    profile: &DesktopProfile,
    obs: &ControlObservation,
    daemon_alive: bool,
    live_entries: Option<&BTreeMap<String, LiveRecord>>,
    tombstones: Option<&BTreeMap<String, TombstoneRecord>>,
) -> serde_json::Value {
    let files_arr: Vec<serde_json::Value> = live_entries
        .map(|m| {
            m.values()
                .map(|r| {
                    serde_json::json!({
                        "path": r.live_path,
                        "origin_path": r.anchor.origin_path,
                        "folder": r.folder,
                        "logical_id": r.logical_id,
                        "physical_id": r.source.physical_id,
                        "bytes": r.source.bytes,
                        "digest": r.source.digest,
                        "logical_revision": r.anchor.entry.identity.logical_revision,
                        "pack_id": r.anchor.pack.id,
                        "pack_manifest_generation": r.anchor.pack_manifest_generation,
                        "offset": r.anchor.entry.offset,
                        "stored_len": r.anchor.entry.stored_len,
                        "compression": r.recipe.format_str(),
                        "encrypted": r.recipe.encrypted
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let tombs_arr: Vec<serde_json::Value> = tombstones
        .map(|m| {
            m.values()
                .map(|t| {
                    serde_json::json!({
                        "logical_id": t.logical_id,
                        "last_live_path": t.last_live_path,
                        "folder": t.folder,
                        "bytes": t.prior_source.bytes,
                        "digest": t.prior_source.digest,
                        "pack_id": t.prior_anchor.pack.id,
                        "pack_manifest_generation": t.prior_anchor.pack_manifest_generation,
                        "deleted_generation": t.deleted_generation,
                        "reason": t.reason,
                        "superseded_by": t.superseded_by
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let effective_phase = if !obs.issues.is_empty()
        && matches!(
            obs.issues.first(),
            Some(WorkspaceIssue::RetainedAttemptHold { .. })
        ) {
        "hold"
    } else {
        obs.phase.as_str()
    };

    serde_json::json!({
        "schema": 1,
        "mode": "marker2_desktop_status",
        "repository_id": profile.public.repo_id,
        "workspace": profile.workspace,
        "state": profile.state,
        "repository": profile.repository,
        "control_root": profile.control_root,
        "target_bytes": profile.target_bytes,
        "compression": profile.default_recipe.format_str(),
        "content_crypt": profile.default_recipe.encrypted,
        "phase": effective_phase,
        "control_phase": obs.phase.as_str(),
        "epoch": obs.epoch,
        "control_sequence": obs.sequence,
        "pause_confirmed": obs.pause_confirmed,
        "sticky_stop": obs.sticky_stop,
        "daemon_alive": daemon_alive,
        "active_pid": if daemon_alive { obs.active_pid } else { None },
        "active_claim": if daemon_alive { obs.active_claim.clone() } else { None },
        "interval_ms": obs.interval_ms,
        "wake_counter": obs.wake_counter,
        "observed_wake_counter": obs.observed_wake_counter,
        "last_wake_at_ms": obs.last_wake_at_ms,
        "next_wake_at_ms": if obs.phase == ControlPhase::Running { obs.next_wake_at_ms } else { None },
        "last_pass_status": obs.last_pass_status,
        "catalog_generation": obs.catalog_generation,
        "pack_manifest_generation": obs.pack_manifest_generation,
        "catalog_seal_digest": obs.catalog_seal_digest,
        "baseline_seal_digest": obs.baseline_seal_digest,
        "pack_count": obs.pack_count,
        "live_files": obs.live_files,
        "files": files_arr,
        "pending_singletons": obs.pending_singletons,
        "issues": obs.issues,
        "tombstone_count": obs.tombstone_count,
        "tombstones": tombs_arr,
        "ordinary_v1_activated": false
    })
}

pub fn desktop_status_with_master(state: &Path, master: &str) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_status_bound(state,master,None)
}
fn desktop_status_bound(state: &Path, master: &str,family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>) -> Result<serde_json::Value> {
    // Try full exclusive read first (cross-verifies catalog on disk); if daemon is mid-pass holding state_lock,
    // read authenticated control observation snapshot seamlessly without blocking!
    if let Ok((auth, key)) = DesktopAuthority::open_bound(state, master,family.clone()) {
        let prof_id = security::identity(&auth.profile.state.join(DESKTOP_SEALED), false)?;
        let ctrl = ControlBoundary::open(
            &key,
            &auth.profile.control_root,
            &auth.profile.state_id,
            &auth.profile.workspace_id,
            &auth.profile.repository_id,
            &auth.profile.public_file_id,
            &prof_id,
            &auth.profile_digest,
        )?;
        let (mut obs, _) = ctrl.verify_ledger_and_observation()?;
        let alive = ctrl.daemon_alive();
        let session = FreshPackedCatalog::open(
            &auth.profile.repository,
            auth.profile.public.binding.clone(),
            &auth.profile.public.repo_id,
            &auth,
            &key,
        )?;
        match inspect_desktop_head(&session, &key)? {
            HeadInspection::EmptyGen0 => {
                obs.catalog_generation = 0;
                obs.pack_manifest_generation = 0;
                return Ok(format_status_json(&auth.profile, &obs, alive, None, None));
            }
            HeadInspection::CleanCommitted {
                catalog,
                catalog_digest,
                baseline: _,
                baseline_digest,
            } => {
                obs.catalog_generation = catalog.generation;
                obs.pack_manifest_generation = catalog.pack_manifest_generation;
                obs.catalog_seal_digest = Some(catalog_digest);
                obs.baseline_seal_digest = Some(baseline_digest);
                obs.live_files = catalog.live_entries.len();
                obs.tombstone_count = catalog.tombstones.len();
                let packs: BTreeSet<&str> = catalog
                    .live_entries
                    .values()
                    .map(|r| r.anchor.pack.id.as_str())
                    .collect();
                obs.pack_count = packs.len();
                return Ok(format_status_json(
                    &auth.profile,
                    &obs,
                    alive,
                    Some(&catalog.live_entries),
                    Some(&catalog.tombstones),
                ));
            }
            HeadInspection::RetainedHold(issue) => {
                if !obs.issues.contains(&issue) {
                    obs.issues.insert(0, issue);
                }
                return Ok(format_status_json(&auth.profile, &obs, alive, None, None));
            }
        }
    }

    let (_, key, profile, _, prof_id, prof_digest) =
        DesktopAuthority::read_public_bound(state, master,family.as_deref())?;
    let ctrl = ControlBoundary::open(
        &key,
        &profile.control_root,
        &profile.state_id,
        &profile.workspace_id,
        &profile.repository_id,
        &profile.public_file_id,
        &prof_id,
        &prof_digest,
    )?;
    let (obs, _) = ctrl.verify_ledger_and_observation()?;
    let alive = ctrl.daemon_alive();
    Ok(format_status_json(&profile, &obs, alive, None, None))
}

pub fn desktop_control_with_master(
    state: &Path,
    action: &str,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_control_bound(state,action,execute,master,None)
}
fn desktop_control_bound(
    state: &Path,
    action: &str,
    execute: bool,
    master: &str,
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && matches!(action, "enable" | "wake" | "pause" | "resume" | "stop"),
        "marker2 desktop control requires --execute and valid action (enable|wake|pause|resume|stop)"
    );
    let (_, key, profile, _, prof_id, prof_digest) =
        DesktopAuthority::read_public_bound(state, master,family.as_deref())?;
    if let Some(f)=&family{f.verify_layout_scope(&profile.workspace,&profile.state,&profile.repository)?;}
    let ctrl = ControlBoundary::open(
        &key,
        &profile.control_root,
        &profile.state_id,
        &profile.workspace_id,
        &profile.repository_id,
        &profile.public_file_id,
        &prof_id,
        &prof_digest,
    )?;
    let (obs, prev) = ctrl.verify_ledger_and_observation()?;
    let alive = ctrl.daemon_alive();
    let kind = match action {
        "enable" => ControlKind::Enable,
        "wake" => ControlKind::Wake,
        "pause" => ControlKind::Pause,
        "resume" => ControlKind::Resume,
        "stop" => ControlKind::Stop,
        _ => unreachable!(),
    };
    let (mut obs, mut prev) = ctrl.append_event(obs, &prev, kind, None)?;
    // If no active daemon currently holds daemon-owner.lock, immediately record observation of Pause or Stop!
    if !alive {
        if obs.phase == ControlPhase::PauseRequested {
            (obs, prev) = ctrl.append_event(obs, &prev, ControlKind::ObservePause, None)?;
        } else if obs.phase == ControlPhase::StopRequested {
            (obs, prev) = ctrl.append_event(obs, &prev, ControlKind::ObserveStop, None)?;
        }
    }
    let _ = prev;
    Ok(format_status_json(&profile, &obs, alive, None, None))
}

fn commit_desktop_generation(
    auth: &DesktopAuthority,
    session: &FreshPackedCatalog<'_, DesktopAuthority>,
    key: &CatalogKey,
    codec: &AnyDataCodec,
    prior_gen: u64,
    prior_cat_digest: &str,
    prior_base_digest: &str,
    old_manifest: &Manifest,
    action_summary: &str,
    pack_op: PackCommitOp<'_>,
    mut next_live: BTreeMap<String, LiveRecord>,
    next_tombstones: BTreeMap<String, TombstoneRecord>,
    held_residents: &mut [ResidentObserved],
    #[cfg(test)] fault_boundary: u8,
) -> Result<(DesktopCatalog, String, String)> {
    let next_gen = prior_gen.checked_add(1).context("catalog gen overflow")?;
    let expected_pack_gen = match &pack_op {
        PackCommitOp::MetadataOnly => old_manifest.generation,
        PackCommitOp::Append { .. } | PackCommitOp::ReplacePair { .. } => old_manifest
            .generation
            .checked_add(1)
            .context("pack gen overflow")?,
    };
    let proposal = fresh_id()?;
    let binding_id = session.base.pack_binding()?;

    // Pre-populate provisional anchors for intent verification (real sealed_manifest_digest filled after pack CAS if pack_op mutates packs).
    let provisional_seal = if expected_pack_gen == old_manifest.generation && old_manifest.generation > 0 {
        hash(&session.base.read_manifest(old_manifest.generation)?)
    } else {
        hash(b"provisional-before-pack-cas")
    };
    match &pack_op {
        PackCommitOp::MetadataOnly => {}
        PackCommitOp::Append { stages, entries, meta } => {
            for (logical_id, rel_path, folder, recipe, witness) in *meta {
                let e = entries
                    .iter()
                    .find(|x| x.identity.logical_id == *logical_id)
                    .context("new pack entry missing")?
                    .clone();
                let p = stages
                    .iter()
                    .find(|s| s.info().id == e.pack_id)
                    .context("new pack stage missing")?
                    .info()
                    .clone();
                let anchor = PackedDataAnchorSuccessor::candidate(
                    auth.profile.public.repo_id.clone(),
                    proposal.clone(),
                    rel_path.clone(),
                    next_gen,
                    expected_pack_gen,
                    provisional_seal.clone(),
                    e,
                    p,
                )?;
                next_live.insert(
                    logical_id.clone(),
                    LiveRecord {
                        logical_id: logical_id.clone(),
                        live_path: rel_path.clone(),
                        folder: folder.clone(),
                        recipe: *recipe,
                        source: witness.clone(),
                        anchor,
                    },
                );
            }
        }
        PackCommitOp::ReplacePair {
            stage,
            changed_entry,
            sibling_entry,
            changed_meta,
            sibling_id,
        } => {
            let (cid, cpath, cfolder, crecipe, cwitness) = changed_meta;
            let p = stage.info().clone();
            let c_anchor = PackedDataAnchorSuccessor::candidate(
                auth.profile.public.repo_id.clone(),
                proposal.clone(),
                cpath.clone(),
                next_gen,
                expected_pack_gen,
                provisional_seal.clone(),
                (*changed_entry).clone(),
                p.clone(),
            )?;
            next_live.insert(
                cid.clone(),
                LiveRecord {
                    logical_id: cid.clone(),
                    live_path: cpath.clone(),
                    folder: cfolder.clone(),
                    recipe: *crecipe,
                    source: cwitness.clone(),
                    anchor: c_anchor,
                },
            );
            let sib_prev = next_live
                .get(*sibling_id)
                .context("relocated sibling missing from live map")?
                .clone();
            let s_anchor = PackedDataAnchorSuccessor::candidate(
                auth.profile.public.repo_id.clone(),
                proposal.clone(),
                sib_prev.anchor.origin_path.clone(),
                next_gen,
                expected_pack_gen,
                provisional_seal,
                (*sibling_entry).clone(),
                p,
            )?;
            next_live.insert(
                (*sibling_id).clone(),
                LiveRecord {
                    anchor: s_anchor,
                    ..sib_prev
                },
            );
        }
    }

    let fence = || -> Result<()> {
        auth.current()?;
        session.guard()?;
        for r in held_residents.iter() {
            r.recheck_meta()?;
        }
        Ok(())
    };
    fence()?;
    for r in held_residents.iter() {
        r.read_verified_bytes()?;
    }

    // Write durable intent FIRST before any PackStore or Catalog mutation!
    let mut intent = DesktopIntent {
        schema: 1,
        repo_id: auth.profile.public.repo_id.clone(),
        binding_id: binding_id.clone(),
        owner_incarnation: session.incarnation.clone(),
        proposal: proposal.clone(),
        expected_catalog: next_gen,
        prior_catalog_digest: prior_cat_digest.to_owned(),
        prior_baseline_digest: prior_base_digest.to_owned(),
        prior_pack_generation: old_manifest.generation,
        expected_pack_generation: expected_pack_gen,
        action_summary: action_summary.to_owned(),
        live_entries: next_live.clone(),
        tombstones: next_tombstones.clone(),
    };

    // If pack_op mutates PackStore, commit PackStore under FencedPackStore, then bind exact manifest seal digest!
    // Wait: notice `inspect_desktop_head` checks `cat.live_entries == intent.live_entries`!
    // So if we write a pre-pack fence file OR update `sealed_manifest_digest` cleanly:
    // Look! In `immutable_pack::append_generation` / `replace_with_relocated_sibling`, `seal_manifest` uses encryption with random nonce (`RcloneCrypt`), so `sealed_manifest_digest` is known only AFTER `publish_manifest`!
    // Just like `FreshPackedCatalog::attach_first` (in `fresh.rs` lines 125-134: `Intent` stores `sources`, `entries`, `packs`, and `FreshCatalog` stores `anchors` with `hash(&sealed)`!), let's write `intent-(G+1)` BEFORE PackStore CAS, and if `pack_op` commits a new pack manifest `expected_pack_gen`, let `inspect_desktop_head` verify every field of `live_entries` + `sealed_manifest_digest == hash(&read_manifest(expected_pack_gen))`!
    let ip = intent_path(&session.base.root, next_gen);
    let i_wire = key.seal(DESKTOP_INTENT_DOMAIN, &next_gen.to_string(), &intent)?;
    write_once(&ip, &i_wire)?;
    let ih = hash(&i_wire);

    #[cfg(test)]
    if fault_boundary == 1 {
        anyhow::bail!("fixture fault 1: process exit right after durable intent before pack CAS");
    }

    let final_manifest_seal = match pack_op {
        PackCommitOp::MetadataOnly => {
            if expected_pack_gen > 0 {
                hash(&session.base.read_manifest(expected_pack_gen)?)
            } else {
                String::new()
            }
        }
        PackCommitOp::Append { stages, entries, meta } => {
            let guarded = FencedPackStore {
                base: &session.base,
                fence: &fence,
            };
            let committed =
                immutable_pack::append_generation(&guarded, old_manifest, stages, entries, codec)?;
            #[cfg(test)]
            if fault_boundary == 2 {
                anyhow::bail!(
                    "fixture fault 2: process exit right after pack manifest CAS before catalog CAS"
                );
            }
            let raw_m = session.base.read_manifest(expected_pack_gen)?;
            ensure!(
                committed.generation == expected_pack_gen
                    && immutable_pack::load_manifest(
                        &session.base,
                        &binding_id,
                        expected_pack_gen,
                        codec
                    )? == committed,
                "marker2 desktop pack manifest readback differs"
            );
            let sd = hash(&raw_m);
            for (logical_id, _, _, _, _) in meta {
                if let Some(rec) = next_live.get_mut(logical_id) {
                    rec.anchor.sealed_manifest_digest = sd.clone();
                    rec.anchor.validate()?;
                }
            }
            intent.live_entries = next_live.clone();
            sd
        }
        PackCommitOp::ReplacePair {
            stage,
            changed_entry,
            sibling_entry,
            changed_meta,
            sibling_id,
        } => {
            let guarded = FencedPackStore {
                base: &session.base,
                fence: &fence,
            };
            let committed = immutable_pack::replace_with_relocated_sibling(
                &guarded,
                old_manifest,
                stage,
                changed_entry,
                sibling_entry,
                codec,
            )?;
            #[cfg(test)]
            if fault_boundary == 2 {
                anyhow::bail!(
                    "fixture fault 2: process exit right after replacement pack CAS before catalog CAS"
                );
            }
            let raw_m = session.base.read_manifest(expected_pack_gen)?;
            ensure!(
                committed.generation == expected_pack_gen
                    && immutable_pack::load_manifest(
                        &session.base,
                        &binding_id,
                        expected_pack_gen,
                        codec
                    )? == committed,
                "marker2 desktop replacement manifest readback differs"
            );
            let sd = hash(&raw_m);
            for id in [&changed_meta.0, sibling_id] {
                if let Some(rec) = next_live.get_mut(id) {
                    rec.anchor.sealed_manifest_digest = sd.clone();
                    rec.anchor.validate()?;
                }
            }
            intent.live_entries = next_live.clone();
            sd
        }
    };
    let _ = final_manifest_seal;

    // Verify cold readback of every touched record in expected_pack_gen before publishing catalog!
    for rec in next_live.values() {
        if rec.anchor.introduced_catalog_generation == next_gen {
            let bytes = immutable_pack::read_bound_data_record(
                &session.base,
                &binding_id,
                rec.anchor.pack_manifest_generation,
                &rec.anchor.sealed_manifest_digest,
                &rec.anchor.entry,
                &rec.anchor.pack,
                codec,
                &fence,
            )?;
            ensure!(
                bytes.len() as u64 == rec.source.bytes && hash(&bytes) == rec.source.digest,
                "marker2 pre-catalog cold readback verification failed for {}",
                rec.live_path
            );
        }
    }

    for r in held_residents.iter() {
        r.read_verified_bytes()?;
    }

    let cat = DesktopCatalog {
        schema: 1,
        repo_id: auth.profile.public.repo_id.clone(),
        binding_id: binding_id.clone(),
        generation: next_gen,
        pack_manifest_generation: expected_pack_gen,
        proposal: proposal.clone(),
        intent_digest: ih.clone(),
        prior_catalog_digest: prior_cat_digest.to_owned(),
        prior_baseline_digest: prior_base_digest.to_owned(),
        live_entries: next_live,
        tombstones: next_tombstones,
    };
    let c_wire = key.seal(DESKTOP_CATALOG_DOMAIN, &next_gen.to_string(), &cat)?;
    repository::publish(&session.catalog_dir(), prior_gen, &c_wire, CAP, &fence)?;
    let ch = hash(&c_wire);

    #[cfg(test)]
    if fault_boundary == 3 {
        anyhow::bail!(
            "fixture fault 3: process exit right after catalog CAS before baseline acknowledgement"
        );
    }

    for r in held_residents.iter() {
        r.read_verified_bytes()?;
    }
    let sources: Vec<SourceWitness> = cat.live_entries.values().map(|r| r.source.clone()).collect();
    let baseline = DesktopBaseline {
        schema: 1,
        generation: next_gen,
        proposal,
        intent_digest: ih,
        catalog_digest: ch.clone(),
        sources,
    };
    let b_wire = key.seal(DESKTOP_BASELINE_DOMAIN, &next_gen.to_string(), &baseline)?;
    write_once(&baseline_path(&session.base.root, next_gen), &b_wire)?;
    let bh = hash(&b_wire);
    fence()?;
    Ok((cat, ch, bh))
}

enum PackCommitOp<'a> {
    MetadataOnly,
    Append {
        stages: &'a [immutable_pack::Stage],
        entries: Vec<Entry>,
        meta: &'a [(String, String, String, FolderRecipe, SourceWitness)],
    },
    ReplacePair {
        stage: &'a immutable_pack::Stage,
        changed_entry: &'a Entry,
        sibling_entry: &'a Entry,
        changed_meta: &'a (String, String, String, FolderRecipe, SourceWitness),
        sibling_id: &'a String,
    },
}

fn anchors_match_excluding_post_cas_seal(
    cat_live: &BTreeMap<String, LiveRecord>,
    intent_live: &BTreeMap<String, LiveRecord>,
    expected_pack_gen: u64,
    actual_manifest_seal: Option<&str>,
) -> bool {
    if cat_live.len() != intent_live.len() {
        return false;
    }
    for (id, c) in cat_live {
        let Some(i) = intent_live.get(id) else {
            return false;
        };
        if c.logical_id != i.logical_id
            || c.live_path != i.live_path
            || c.folder != i.folder
            || c.recipe != i.recipe
            || c.source != i.source
        {
            return false;
        }
        let mut adjusted = i.anchor.clone();
        if c.anchor.introduced_catalog_generation == i.anchor.introduced_catalog_generation
            && c.anchor.pack_manifest_generation == expected_pack_gen
        {
            if let Some(sd) = actual_manifest_seal {
                adjusted.sealed_manifest_digest = sd.to_owned();
            }
        }
        if c.anchor != adjusted {
            return false;
        }
    }
    true
}

fn load_prior_state(
    auth: &DesktopAuthority,
    session: &FreshPackedCatalog<'_, DesktopAuthority>,
    key: &CatalogKey,
    codec: &AnyDataCodec,
) -> Result<
    std::result::Result<
        (
            u64,
            String,
            String,
            Manifest,
            BTreeMap<String, LiveRecord>,
            BTreeMap<String, TombstoneRecord>,
        ),
        WorkspaceIssue,
    >,
> {
    session.guard()?;
    let cat_dir = session.catalog_dir();
    let repo_root = &session.base.root;
    let latest_cat = repository::latest(&cat_dir)?;
    let latest_pack = session.base.latest_pack()?;
    let binding_id = session.base.pack_binding()?;

    if fs::symlink_metadata(&intent_path(repo_root, latest_cat + 1)).is_ok() {
        return Ok(Err(WorkspaceIssue::RetainedAttemptHold {
            detail: format!("retained_intent_before_catalog_commit_gen_{}", latest_cat + 1),
            catalog_generation: latest_cat,
            pack_generation: latest_pack,
        }));
    }
    if latest_cat == 0 {
        if latest_pack != 0 {
            return Ok(Err(WorkspaceIssue::RetainedAttemptHold {
                detail: "pack_generation_nonzero_without_catalog".to_owned(),
                catalog_generation: 0,
                pack_generation: latest_pack,
            }));
        }
        let empty = Manifest {
            generation: 0,
            binding_id,
            entries: BTreeMap::new(),
            packs: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        };
        return Ok(Ok((
            0,
            hash(b"gen0-catalog"),
            hash(b"gen0-baseline"),
            empty,
            BTreeMap::new(),
            BTreeMap::new(),
        )));
    }

    let i_wire = match read_held(&intent_path(repo_root, latest_cat)) {
        Ok(w) => w,
        Err(_) => {
            return Ok(Err(WorkspaceIssue::RetainedAttemptHold {
                detail: format!("missing_intent_gen_{latest_cat}"),
                catalog_generation: latest_cat,
                pack_generation: latest_pack,
            }))
        }
    };
    let intent: DesktopIntent =
        key.open(DESKTOP_INTENT_DOMAIN, &latest_cat.to_string(), &i_wire)?;
    let ih = hash(&i_wire);
    let c_wire = read_held(&repository::gen(&cat_dir, latest_cat))?;
    let cat: DesktopCatalog =
        key.open(DESKTOP_CATALOG_DOMAIN, &latest_cat.to_string(), &c_wire)?;
    let ch = hash(&c_wire);
    let manifest_seal = if latest_pack > 0 {
        Some(hash(&session.base.read_manifest(latest_pack)?))
    } else {
        None
    };
    ensure!(
        cat.schema == 1
            && cat.generation == latest_cat
            && cat.repo_id == auth.profile.public.repo_id
            && cat.binding_id == binding_id
            && cat.intent_digest == ih
            && cat.proposal == intent.proposal
            && cat.pack_manifest_generation == latest_pack
            && cat.pack_manifest_generation == intent.expected_pack_generation
            && cat.tombstones == intent.tombstones
            && anchors_match_excluding_post_cas_seal(
                &cat.live_entries,
                &intent.live_entries,
                latest_pack,
                manifest_seal.as_deref()
            ),
        "marker2 desktop committed catalog disagrees with durable intent"
    );
    let bp = baseline_path(repo_root, latest_cat);
    if fs::symlink_metadata(&bp).is_err() {
        return Ok(Err(WorkspaceIssue::RetainedAttemptHold {
            detail: format!("catalog_committed_baseline_unacknowledged_gen_{latest_cat}"),
            catalog_generation: latest_cat,
            pack_generation: latest_pack,
        }));
    }
    let b_wire = read_held(&bp)?;
    let base: DesktopBaseline =
        key.open(DESKTOP_BASELINE_DOMAIN, &latest_cat.to_string(), &b_wire)?;
    let bh = hash(&b_wire);
    let expected_sources: Vec<SourceWitness> =
        cat.live_entries.values().map(|r| r.source.clone()).collect();
    ensure!(
        base.schema == 1
            && base.generation == latest_cat
            && base.proposal == cat.proposal
            && base.intent_digest == ih
            && base.catalog_digest == ch
            && base.sources == expected_sources,
        "marker2 desktop committed baseline disagrees with catalog"
    );
    let manifest = if latest_pack == 0 {
        Manifest {
            generation: 0,
            binding_id,
            entries: BTreeMap::new(),
            packs: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        }
    } else {
        immutable_pack::load_manifest(&session.base, &binding_id, latest_pack, codec)?
    };
    Ok(Ok((
        latest_cat,
        ch,
        bh,
        manifest,
        cat.live_entries,
        cat.tombstones,
    )))
}

pub fn desktop_run_pass_with_master(
    state: &Path,
    require_running_control: bool,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    #[cfg(test)]
    {
        desktop_run_pass_inner(state, require_running_control, execute, master, 0)
    }
    #[cfg(not(test))]
    {
        desktop_run_pass_inner(state, require_running_control, execute, master)
    }
}

fn desktop_run_pass_inner(
    state: &Path,
    require_running_control: bool,
    execute: bool,
    master: &str,
    #[cfg(test)] fault_boundary: u8,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_run_pass_bound_inner(state,require_running_control,execute,master,None,#[cfg(test)] fault_boundary)
}
fn desktop_run_pass_bound(state:&Path,require_running_control:bool,execute:bool,master:&str,family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>)->Result<serde_json::Value>{
    desktop_run_pass_bound_inner(state,require_running_control,execute,master,family,#[cfg(test)] 0)
}
fn desktop_run_pass_bound_inner(
    state: &Path,
    require_running_control: bool,
    execute: bool,
    master: &str,
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
    #[cfg(test)] fault_boundary: u8,
) -> Result<serde_json::Value> {
    ensure!(execute, "marker2 desktop pass requires --execute");
    let (auth, key) = DesktopAuthority::open_bound(state, master,family.clone())?;
    let prof_id = security::identity(&auth.profile.state.join(DESKTOP_SEALED), false)?;

    // Check control boundary first!
    {
        let ctrl = ControlBoundary::open(
            &key,
            &auth.profile.control_root,
            &auth.profile.state_id,
            &auth.profile.workspace_id,
            &auth.profile.repository_id,
            &auth.profile.public_file_id,
            &prof_id,
            &auth.profile_digest,
        )?;
        let (mut obs, prev) = ctrl.verify_ledger_and_observation()?;
        if obs.phase == ControlPhase::StopRequested {
            let (obs, _) = ctrl.append_event(obs, &prev, ControlKind::ObserveStop, None)?;
            return Ok(format_status_json(&auth.profile, &obs, ctrl.daemon_alive(), None, None));
        }
        if obs.phase == ControlPhase::Stopped || obs.sticky_stop {
            return Ok(format_status_json(&auth.profile, &obs, ctrl.daemon_alive(), None, None));
        }
        if obs.phase == ControlPhase::PauseRequested {
            let (obs, _) = ctrl.append_event(obs, &prev, ControlKind::ObservePause, None)?;
            return Ok(format_status_json(&auth.profile, &obs, ctrl.daemon_alive(), None, None));
        }
        if obs.phase == ControlPhase::Paused {
            return Ok(format_status_json(&auth.profile, &obs, ctrl.daemon_alive(), None, None));
        }
        if require_running_control && obs.phase != ControlPhase::Running {
            return Ok(format_status_json(&auth.profile, &obs, ctrl.daemon_alive(), None, None));
        }
        obs.last_wake_at_ms = Some(now_ms());
        obs.observed_wake_counter = obs.wake_counter;
        if obs.phase == ControlPhase::Running {
            obs.next_wake_at_ms = Some(now_ms().saturating_add(obs.interval_ms));
        }
        ctrl.save_observation(&obs)?;
    }

    let codec = AnyDataCodec::new(master, &auth.profile)?;
    let session = FreshPackedCatalog::open(
        &auth.profile.repository,
        auth.profile.public.binding.clone(),
        &auth.profile.public.repo_id,
        &auth,
        &key,
    )?;

    let (mut cur_gen, mut cur_ch, mut cur_bh, mut cur_manifest, mut live_map, tombstones) =
        match load_prior_state(&auth, &session, &key, &codec)? {
            Ok(tuple) => tuple,
            Err(hold_issue) => {
                let ctrl = ControlBoundary::open(
                    &key,
                    &auth.profile.control_root,
                    &auth.profile.state_id,
                    &auth.profile.workspace_id,
                    &auth.profile.repository_id,
                    &auth.profile.public_file_id,
                    &prof_id,
                    &auth.profile_digest,
                )?;
                let (mut obs, _) = ctrl.verify_ledger_and_observation()?;
                obs.last_pass_status = "held_retained_attempt".to_owned();
                obs.issues = vec![hold_issue];
                ctrl.save_observation(&obs)?;
                return Ok(format_status_json(
                    &auth.profile,
                    &obs,
                    ctrl.daemon_alive(),
                    None,
                    None,
                ));
            }
        };

    // Perform exact workspace census!
    let (mut residents, folder_ids) = scan_workspace_census(&auth)?;
    let by_path: BTreeMap<String, usize> = residents
        .iter()
        .enumerate()
        .map(|(idx, r)| (r.rel_path.to_ascii_lowercase(), idx))
        .collect();
    let by_phys: BTreeMap<String, usize> = residents
        .iter()
        .enumerate()
        .map(|(idx, r)| (r.physical_id.clone(), idx))
        .collect();

    let mut issues = Vec::new();
    let mut claimed_resident_indices = BTreeSet::new();
    let mut unchanged_by_folder: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
    let mut modified_by_folder: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
    let mut same_dir_renames: Vec<(String, String, usize)> = Vec::new();

    for (logical_id, prior) in &live_map {
        let key_lc = prior.live_path.to_ascii_lowercase();
        if let Some(&idx) = by_path.get(&key_lc) {
            claimed_resident_indices.insert(idx);
            let obs = &residents[idx];
            if obs.physical_id != prior.source.physical_id {
                issues.push(WorkspaceIssue::SameNameNewFileIdConflict {
                    path: prior.live_path.clone(),
                    logical_id: logical_id.clone(),
                    expected_physical_id: prior.source.physical_id.clone(),
                    observed_physical_id: obs.physical_id.clone(),
                    observed_bytes: obs.bytes,
                    observed_digest: obs.digest.clone(),
                });
            } else if obs.recipe != prior.recipe {
                issues.push(WorkspaceIssue::CrossScopeMovePending {
                    logical_id: logical_id.clone(),
                    old_path: prior.live_path.clone(),
                    new_path: obs.rel_path.clone(),
                    old_folder: prior.folder.clone(),
                    new_folder: obs.folder.clone(),
                    old_compression: prior.recipe.format_str().to_owned(),
                    old_encrypted: prior.recipe.encrypted,
                    new_compression: obs.recipe.format_str().to_owned(),
                    new_encrypted: obs.recipe.encrypted,
                    bytes: obs.bytes,
                    digest: obs.digest.clone(),
                    content_modified: obs.digest != prior.source.digest || obs.bytes != prior.source.bytes,
                });
            } else if obs.bytes == prior.source.bytes && obs.digest == prior.source.digest {
                unchanged_by_folder
                    .entry(obs.folder.clone())
                    .or_default()
                    .push((logical_id.clone(), idx));
            } else {
                modified_by_folder
                    .entry(obs.folder.clone())
                    .or_default()
                    .push((logical_id.clone(), idx));
            }
        } else if let Some(&idx) = by_phys.get(&prior.source.physical_id) {
            // Prior path is absent, and exact physical FileID moved to another path!
            claimed_resident_indices.insert(idx);
            let obs = &residents[idx];
            let dest_occupied_by_other_prior = live_map
                .values()
                .any(|other| other.logical_id != *logical_id && other.live_path.eq_ignore_ascii_case(&obs.rel_path));
            if dest_occupied_by_other_prior {
                issues.push(WorkspaceIssue::SameNameNewFileIdConflict {
                    path: obs.rel_path.clone(),
                    logical_id: logical_id.clone(),
                    expected_physical_id: "occupied_by_another_tracked_entry".to_owned(),
                    observed_physical_id: obs.physical_id.clone(),
                    observed_bytes: obs.bytes,
                    observed_digest: obs.digest.clone(),
                });
            } else if obs.folder == prior.folder && obs.recipe == prior.recipe {
                if obs.bytes == prior.source.bytes && obs.digest == prior.source.digest {
                    same_dir_renames.push((logical_id.clone(), obs.rel_path.clone(), idx));
                } else {
                    issues.push(WorkspaceIssue::RenamedWithModifiedContentHold {
                        logical_id: logical_id.clone(),
                        old_path: prior.live_path.clone(),
                        new_path: obs.rel_path.clone(),
                        physical_id: obs.physical_id.clone(),
                    });
                }
            } else {
                issues.push(WorkspaceIssue::CrossScopeMovePending {
                    logical_id: logical_id.clone(),
                    old_path: prior.live_path.clone(),
                    new_path: obs.rel_path.clone(),
                    old_folder: prior.folder.clone(),
                    new_folder: obs.folder.clone(),
                    old_compression: prior.recipe.format_str().to_owned(),
                    old_encrypted: prior.recipe.encrypted,
                    new_compression: obs.recipe.format_str().to_owned(),
                    new_encrypted: obs.recipe.encrypted,
                    bytes: obs.bytes,
                    digest: obs.digest.clone(),
                    content_modified: obs.digest != prior.source.digest || obs.bytes != prior.source.bytes,
                });
            }
        } else {
            // Missing tracked source with unconfirmed deletion facts -> recoverable HOLD!
            issues.push(WorkspaceIssue::MissingSourceDeleteHold {
                path: prior.live_path.clone(),
                logical_id: logical_id.clone(),
                expected_physical_id: prior.source.physical_id.clone(),
                bytes: prior.source.bytes,
                digest: prior.source.digest.clone(),
                pack_id: prior.anchor.pack.id.clone(),
            });
        }
    }

    // Collect brand-new files per folder (not claimed by any prior entry).
    let mut fresh_by_folder: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for idx in 0..residents.len() {
        if !claimed_resident_indices.contains(&idx) {
            fresh_by_folder
                .entry(residents[idx].folder.clone())
                .or_default()
                .push(idx);
        }
    }

    let mut pending_singletons = Vec::new();
    let mut pass_status = "idle_no_changes".to_owned();

    // Even if there are issues, compute pending singletons for visibility so UI always sees waiting singletons!
    for (folder, indices) in &fresh_by_folder {
        let mod_count = modified_by_folder.get(folder).map_or(0, Vec::len);
        if indices.len() == 1 && mod_count == 0 {
            let r = &residents[indices[0]];
            pending_singletons.push(PendingSingletonView {
                path: r.rel_path.clone(),
                folder: r.folder.clone(),
                physical_id: r.physical_id.clone(),
                bytes: r.bytes,
                digest: r.digest.clone(),
                compression: r.recipe.format_str().to_owned(),
                encrypted: r.recipe.encrypted,
                reason: "waiting_same_directory_peer".to_owned(),
            });
        }
    }

    // Exact prior census gate: if any conflict, missing-source delete HOLD, or cross-scope move HOLD exists,
    // fail closed without mutating catalog or creating stage files!
    if !issues.is_empty() {
        pass_status = "held_pending_review".to_owned();
    } else {
        // 1. Commit same-directory lossless renames first if any!
        if !same_dir_renames.is_empty() {
            let mut next_live = live_map.clone();
            for (logical_id, new_path, idx) in &same_dir_renames {
                let _obs = &residents[*idx];
                if let Some(rec) = next_live.get_mut(logical_id) {
                    rec.live_path = new_path.clone();
                    rec.source.path = new_path.clone();
                }
            }
            let (cat, ch, bh) = commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "same_directory_rename",
                PackCommitOp::MetadataOnly,
                next_live,
                tombstones.clone(),
                &mut residents,
                #[cfg(test)]
                fault_boundary,
            )?;
            cur_gen = cat.generation;
            cur_ch = ch;
            cur_bh = bh;
            live_map = cat.live_entries;
            pass_status = "committed_namespace_rename".to_owned();
        }

        // 2. Process single-modified-file + unchanged-sibling replacements per folder (when folder has 1 modified & 0 fresh)!
        let all_folders: BTreeSet<String> = fresh_by_folder
            .keys()
            .chain(modified_by_folder.keys())
            .cloned()
            .collect();
        let binding_id = session.base.pack_binding()?;
        let parent_hash = hash(format!("packed-desktop-parent/{binding_id}").as_bytes());
        let builder = PackBuilder::new(
            auth.profile.repository.join("stage"),
            auth.profile.target_bytes,
        )?;

        let mut batch_encoded = Vec::new();
        let mut batch_meta: Vec<(String, String, String, FolderRecipe, SourceWitness)> = Vec::new();
        pending_singletons.clear();

        for folder in all_folders {
            let fresh_idxs = fresh_by_folder.get(&folder).cloned().unwrap_or_default();
            let mod_items = modified_by_folder.get(&folder).cloned().unwrap_or_default();

            if mod_items.len() == 1 && fresh_idxs.is_empty() {
                // Single modified existing record in this folder: pair with one verified unchanged same-folder sibling!
                let (changed_id, changed_idx) = &mod_items[0];
                let prior_rec = live_map.get(changed_id).context("prior modified record")?.clone();
                let mut candidates = unchanged_by_folder.get(&folder).cloned().unwrap_or_default();
                candidates.sort_by(|(a, _), (b, _)| {
                    let pa = live_map.get(a).map(|r| r.live_path.as_str()).unwrap_or("");
                    let pb = live_map.get(b).map(|r| r.live_path.as_str()).unwrap_or("");
                    pa.cmp(pb)
                });
                let sibling_choice = candidates
                    .into_iter()
                    .find(|(sid, _)| sid != changed_id && live_map.get(sid).is_some_and(|s| s.anchor.pack.class == prior_rec.anchor.pack.class));

                let Some((sibling_id, _)) = sibling_choice else {
                    let r = &residents[*changed_idx];
                    issues.push(WorkspaceIssue::ReplacementWaitingSibling {
                        path: r.rel_path.clone(),
                        logical_id: changed_id.clone(),
                        folder: folder.clone(),
                        bytes: r.bytes,
                    });
                    continue;
                };

                let changed_bytes = residents[*changed_idx].read_verified_bytes()?;
                let r = &residents[*changed_idx];
                let next_rev = prior_rec
                    .anchor
                    .entry
                    .identity
                    .logical_revision
                    .checked_add(1)
                    .context("logical rev overflow")?;
                let new_rec = immutable_pack::prepare_scoped(
                    changed_id.clone(),
                    r.digest.clone(),
                    next_rev,
                    prior_rec.anchor.entry.identity.policy_revision,
                    binding_id.clone(),
                    prior_rec.anchor.entry.identity.directory_id.clone(),
                    prior_rec.anchor.entry.placement.clone(),
                    Domain::Data,
                    r.recipe.format,
                    r.recipe.encrypted,
                    r.recipe.encrypted.then_some(1),
                    &changed_bytes,
                    &codec,
                )?;
                let unchanged_wire = immutable_pack::copy_committed_live_record(
                    &session.base,
                    &binding_id,
                    cur_manifest.generation,
                    &sibling_id,
                    Domain::Data,
                    &codec,
                )?;
                // Verify both fit in one pack BEFORE writing stage if possible via range check!
                let ranges = builder.data_directory_ranges(&[new_rec, unchanged_wire])?;
                if ranges.len() != 1 || ranges[0].len() != 2 {
                    issues.push(WorkspaceIssue::ReplacementWaitingSibling {
                        path: r.rel_path.clone(),
                        logical_id: changed_id.clone(),
                        folder: folder.clone(),
                        bytes: r.bytes,
                    });
                    continue;
                }
                // Re-prepare to build actual stage cleanly
                let new_rec = immutable_pack::prepare_scoped(
                    changed_id.clone(),
                    r.digest.clone(),
                    next_rev,
                    prior_rec.anchor.entry.identity.policy_revision,
                    binding_id.clone(),
                    prior_rec.anchor.entry.identity.directory_id.clone(),
                    prior_rec.anchor.entry.placement.clone(),
                    Domain::Data,
                    r.recipe.format,
                    r.recipe.encrypted,
                    r.recipe.encrypted.then_some(1),
                    &changed_bytes,
                    &codec,
                )?;
                let unchanged_wire = immutable_pack::copy_committed_live_record(
                    &session.base,
                    &binding_id,
                    cur_manifest.generation,
                    &sibling_id,
                    Domain::Data,
                    &codec,
                )?;
                let (stages, entries) =
                    builder.build(Domain::Data, &[new_rec, unchanged_wire], GroupMode::Directory, &codec)?;
                ensure!(
                    stages.len() == 1 && entries.len() == 2,
                    "marker2 replacement sibling pair must form 1 pack"
                );
                let ce = entries
                    .iter()
                    .find(|e| e.identity.logical_id == *changed_id)
                    .context("changed entry")?
                    .clone();
                let se = entries
                    .iter()
                    .find(|e| e.identity.logical_id == sibling_id)
                    .context("sibling entry")?
                    .clone();
                let cwitness = SourceWitness {
                    logical_id: changed_id.clone(),
                    path: r.rel_path.clone(),
                    physical_id: r.physical_id.clone(),
                    bytes: r.bytes,
                    digest: r.digest.clone(),
                };
                let cmeta = (
                    changed_id.clone(),
                    r.rel_path.clone(),
                    r.folder.clone(),
                    r.recipe,
                    cwitness,
                );
                let (cat, ch, bh) = commit_desktop_generation(
                    &auth,
                    &session,
                    &key,
                    &codec,
                    cur_gen,
                    &cur_ch,
                    &cur_bh,
                    &cur_manifest,
                    "replace_changed_with_relocated_sibling",
                    PackCommitOp::ReplacePair {
                        stage: &stages[0],
                        changed_entry: &ce,
                        sibling_entry: &se,
                        changed_meta: &cmeta,
                        sibling_id: &sibling_id,
                    },
                    live_map.clone(),
                    tombstones.clone(),
                    &mut residents,
                    #[cfg(test)]
                    fault_boundary,
                )?;
                cur_gen = cat.generation;
                cur_ch = ch;
                cur_bh = bh;
                live_map = cat.live_entries;
                cur_manifest = immutable_pack::load_manifest(
                    &session.base,
                    &binding_id,
                    cat.pack_manifest_generation,
                    &codec,
                )?;
                pass_status = "committed_replacement_pair".to_owned();
                continue;
            }

            // Otherwise we have fresh_idxs and/or >=1 mod_items together in this folder!
            let fid = folder_ids
                .get(&folder)
                .context("folder physical id missing")?
                .clone();
            let default_dir_hash =
                hash(format!("packed-desktop-directory/{binding_id}/{fid}").as_bytes());
            let mut folder_encoded = Vec::new();
            let mut folder_meta = Vec::new();
            let mut total_bytes = 0u64;

            for (mod_id, idx) in &mod_items {
                let bytes = residents[*idx].read_verified_bytes()?;
                let r = &residents[*idx];
                total_bytes = total_bytes
                    .checked_add(r.bytes)
                    .context("folder bytes overflow")?;
                ensure!(total_bytes <= MAX_PASS_BYTES, "marker2 pass logical cap exceeded");
                let prior_rec = live_map.get(mod_id).context("prior modified record")?;
                let next_rev = prior_rec
                    .anchor
                    .entry
                    .identity
                    .logical_revision
                    .checked_add(1)
                    .context("rev overflow")?;
                let enc = immutable_pack::prepare_scoped(
                    mod_id.clone(),
                    r.digest.clone(),
                    next_rev,
                    prior_rec.anchor.entry.identity.policy_revision,
                    binding_id.clone(),
                    prior_rec.anchor.entry.identity.directory_id.clone(),
                    prior_rec.anchor.entry.placement.clone(),
                    Domain::Data,
                    r.recipe.format,
                    r.recipe.encrypted,
                    r.recipe.encrypted.then_some(1),
                    &bytes,
                    &codec,
                )?;
                let w = SourceWitness {
                    logical_id: mod_id.clone(),
                    path: r.rel_path.clone(),
                    physical_id: r.physical_id.clone(),
                    bytes: r.bytes,
                    digest: r.digest.clone(),
                };
                folder_encoded.push(enc);
                folder_meta.push((mod_id.clone(), r.rel_path.clone(), r.folder.clone(), r.recipe, w));
            }

            for idx in &fresh_idxs {
                let bytes = residents[*idx].read_verified_bytes()?;
                let r = &residents[*idx];
                total_bytes = total_bytes
                    .checked_add(r.bytes)
                    .context("folder bytes overflow")?;
                ensure!(total_bytes <= MAX_PASS_BYTES, "marker2 pass logical cap exceeded");
                let lid = fresh_id()?;
                // Use existing folder directory_id if folder already has prior anchors with same recipe, else deterministic folder hash.
                let dir_hash = live_map
                    .values()
                    .find(|p| p.folder == folder && p.recipe == r.recipe)
                    .map(|p| p.anchor.entry.identity.directory_id.clone())
                    .unwrap_or_else(|| default_dir_hash.clone());
                let placement = live_map
                    .values()
                    .find(|p| p.folder == folder && p.recipe == r.recipe)
                    .map(|p| p.anchor.entry.placement.clone())
                    .unwrap_or_else(|| Placement {
                        parent_id: parent_hash.clone(),
                        temperature: 1,
                    });
                let enc = immutable_pack::prepare_scoped(
                    lid.clone(),
                    r.digest.clone(),
                    1,
                    r.recipe.policy_revision(),
                    binding_id.clone(),
                    dir_hash,
                    placement,
                    Domain::Data,
                    r.recipe.format,
                    r.recipe.encrypted,
                    r.recipe.encrypted.then_some(1),
                    &bytes,
                    &codec,
                )?;
                let w = SourceWitness {
                    logical_id: lid.clone(),
                    path: r.rel_path.clone(),
                    physical_id: r.physical_id.clone(),
                    bytes: r.bytes,
                    digest: r.digest.clone(),
                };
                folder_encoded.push(enc);
                folder_meta.push((lid, r.rel_path.clone(), r.folder.clone(), r.recipe, w));
            }

            if folder_encoded.is_empty() {
                continue;
            }

            // Compute pack ranges BEFORE writing any stage files!
            let ranges = builder.data_directory_ranges(&folder_encoded)?;
            let mut keep = vec![false; folder_encoded.len()];
            for rg in ranges {
                if rg.len() < 2 {
                    for i in rg {
                        let (_, rel, fld, rec, w) = &folder_meta[i];
                        pending_singletons.push(PendingSingletonView {
                            path: rel.clone(),
                            folder: fld.clone(),
                            physical_id: w.physical_id.clone(),
                            bytes: w.bytes,
                            digest: w.digest.clone(),
                            compression: rec.format_str().to_owned(),
                            encrypted: rec.encrypted,
                            reason: "waiting_for_complete_pack_pair".to_owned(),
                        });
                    }
                } else {
                    for i in rg {
                        keep[i] = true;
                    }
                }
            }
            for ((enc, meta), k) in folder_encoded
                .into_iter()
                .zip(folder_meta.into_iter())
                .zip(keep)
            {
                if k {
                    batch_encoded.push(enc);
                    batch_meta.push(meta);
                }
            }
        }

        if !batch_encoded.is_empty() {
            let mut stages = Vec::new();
            let mut entries = Vec::new();
            for rg in builder.data_directory_ranges(&batch_encoded)? {
                ensure!(
                    rg.len() >= 2,
                    "marker2 internal invariant: singleton range must never build stage"
                );
                let (ps, es) =
                    builder.build(Domain::Data, &batch_encoded[rg.clone()], GroupMode::Directory, &codec)?;
                ensure!(
                    ps.len() == 1 && es.len() == rg.len(),
                    "marker2 complete group stage mismatch"
                );
                stages.extend(ps);
                entries.extend(es);
            }
            let (cat, ch, bh) = commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "pack_directory_groups",
                PackCommitOp::Append {
                    stages: &stages,
                    entries,
                    meta: &batch_meta,
                },
                live_map.clone(),
                tombstones.clone(),
                &mut residents,
                #[cfg(test)]
                fault_boundary,
            )?;
            cur_gen = cat.generation;
            cur_ch = ch;
            cur_bh = bh;
            live_map = cat.live_entries;
            cur_manifest = immutable_pack::load_manifest(
                &session.base,
                &binding_id,
                cat.pack_manifest_generation,
                &codec,
            )?;
            pass_status = "committed_data_packs".to_owned();
        } else if !pending_singletons.is_empty() && pass_status == "idle_no_changes" {
            pass_status = "waiting_for_complete_group".to_owned();
        } else if !issues.is_empty() && pass_status == "idle_no_changes" {
            pass_status = "held_pending_review".to_owned();
        }
    }

    let packs: BTreeSet<&str> = live_map
        .values()
        .map(|r| r.anchor.pack.id.as_str())
        .collect();
    let ctrl = ControlBoundary::open(
        &key,
        &auth.profile.control_root,
        &auth.profile.state_id,
        &auth.profile.workspace_id,
        &auth.profile.repository_id,
        &auth.profile.public_file_id,
        &prof_id,
        &auth.profile_digest,
    )?;
    let (mut obs, _) = ctrl.verify_ledger_and_observation()?;
    obs.last_pass_status = pass_status;
    obs.catalog_generation = cur_gen;
    obs.pack_manifest_generation = cur_manifest.generation;
    obs.catalog_seal_digest = (cur_gen > 0).then_some(cur_ch);
    obs.baseline_seal_digest = (cur_gen > 0).then_some(cur_bh);
    obs.pack_count = packs.len();
    obs.live_files = live_map.len();
    obs.pending_singletons = pending_singletons;
    obs.issues = issues;
    obs.tombstone_count = tombstones.len();
    ctrl.save_observation(&obs)?;
    let alive = ctrl.daemon_alive();
    Ok(format_status_json(
        &auth.profile,
        &obs,
        alive,
        Some(&live_map),
        Some(&tombstones),
    ))
}

pub fn desktop_resolve_with_master(
    state: &Path,
    action: &str,
    target_id_or_path: &str,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_resolve_bound(state,action,target_id_or_path,execute,master,None)
}
fn desktop_resolve_bound(
    state: &Path,
    action: &str,
    target_id_or_path: &str,
    execute: bool,
    master: &str,
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(
        execute
            && matches!(
                action,
                "recover-missing"
                    | "confirm-delete"
                    | "restore-tombstone"
                    | "approve-cross-move"
                    | "reconcile-committed-head"
            ),
        "marker2 desktop resolve requires --execute and valid action"
    );
    let (auth, key) = DesktopAuthority::open_bound(state, master,family.clone())?;
    let codec = AnyDataCodec::new(master, &auth.profile)?;
    let session = FreshPackedCatalog::open(
        &auth.profile.repository,
        auth.profile.public.binding.clone(),
        &auth.profile.public.repo_id,
        &auth,
        &key,
    )?;
    let binding_id = session.base.pack_binding()?;

    if action == "reconcile-committed-head" {
        let cat_dir = session.catalog_dir();
        let latest_cat = repository::latest(&cat_dir)?;
        let latest_pack = session.base.latest_pack()?;
        ensure!(latest_cat > 0, "no committed catalog head to reconcile");
        let bp = baseline_path(&session.base.root, latest_cat);
        ensure!(
            fs::symlink_metadata(&bp).is_err(),
            "baseline already acknowledged for current catalog head"
        );
        let i_wire = read_held(&intent_path(&session.base.root, latest_cat))?;
        let intent: DesktopIntent =
            key.open(DESKTOP_INTENT_DOMAIN, &latest_cat.to_string(), &i_wire)?;
        let ih = hash(&i_wire);
        let c_wire = read_held(&repository::gen(&cat_dir, latest_cat))?;
        let cat: DesktopCatalog =
            key.open(DESKTOP_CATALOG_DOMAIN, &latest_cat.to_string(), &c_wire)?;
        let ch = hash(&c_wire);
        let manifest_seal = (latest_pack > 0)
            .then(|| session.base.read_manifest(latest_pack).map(|v| hash(&v)))
            .transpose()?;
        ensure!(
            cat.intent_digest == ih
                && cat.pack_manifest_generation == latest_pack
                && anchors_match_excluding_post_cas_seal(
                    &cat.live_entries,
                    &intent.live_entries,
                    latest_pack,
                    manifest_seal.as_deref()
                ),
            "committed catalog head does not match durable intent"
        );
        for rec in cat.live_entries.values() {
            let bytes = immutable_pack::read_bound_data_record(
                &session.base,
                &binding_id,
                rec.anchor.pack_manifest_generation,
                &rec.anchor.sealed_manifest_digest,
                &rec.anchor.entry,
                &rec.anchor.pack,
                &codec,
                || auth.current(),
            )?;
            ensure!(
                bytes.len() as u64 == rec.source.bytes && hash(&bytes) == rec.source.digest,
                "committed pack record verification failed during head reconciliation"
            );
        }
        let sources: Vec<SourceWitness> =
            cat.live_entries.values().map(|r| r.source.clone()).collect();
        let base = DesktopBaseline {
            schema: 1,
            generation: latest_cat,
            proposal: cat.proposal.clone(),
            intent_digest: ih,
            catalog_digest: ch,
            sources,
        };
        write_once(
            &bp,
            &key.seal(DESKTOP_BASELINE_DOMAIN, &latest_cat.to_string(), &base)?,
        )?;
        drop(session);
        drop(auth);
        return desktop_run_pass_bound(state,false,true,master,family.clone());
    }

    let (cur_gen, cur_ch, cur_bh, cur_manifest, mut live_map, mut tombstones) =
        match load_prior_state(&auth, &session, &key, &codec)? {
            Ok(t) => t,
            Err(_) => anyhow::bail!(
                "marker2 repository has an unresolved retained commit attempt; inspect before resolve"
            ),
        };
    ensure!(cur_gen > 0, "marker2 catalog has no committed records yet");

    match action {
        "recover-missing" => {
            let target_id = live_map
                .iter()
                .find(|(id, r)| {
                    *id == target_id_or_path
                        || r.live_path.eq_ignore_ascii_case(target_id_or_path)
                })
                .map(|(id, _)| id.clone())
                .context("target missing entry not found in live catalog")?;
            let rec = live_map.get(&target_id).unwrap().clone();
            let dst = auth
                .profile
                .workspace
                .join(rec.live_path.replace('/', "\\"));
            absent(&dst).context("destination path already exists; will not overwrite")?;
            if let Some(parent) = dst.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
            }
            let bytes = immutable_pack::read_bound_data_record(
                &session.base,
                &binding_id,
                rec.anchor.pack_manifest_generation,
                &rec.anchor.sealed_manifest_digest,
                &rec.anchor.entry,
                &rec.anchor.pack,
                &codec,
                || auth.current(),
            )?;
            ensure!(
                bytes.len() as u64 == rec.source.bytes && hash(&bytes) == rec.source.digest,
                "pack record integrity mismatch during recovery"
            );
            write_once(&dst, &bytes)?;
            let new_pid = security::identity(&dst, false)?;
            if let Some(entry) = live_map.get_mut(&target_id) {
                entry.source.physical_id = new_pid;
            }
            let (mut residents, _) = scan_workspace_census(&auth)?;
            commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "recover_missing_from_pack",
                PackCommitOp::MetadataOnly,
                live_map,
                tombstones,
                &mut residents,
                #[cfg(test)]
                0,
            )?;
        }
        "confirm-delete" => {
            let target_id = live_map
                .iter()
                .find(|(id, r)| {
                    *id == target_id_or_path
                        || r.live_path.eq_ignore_ascii_case(target_id_or_path)
                })
                .map(|(id, _)| id.clone())
                .context("target entry for logical delete not found in live catalog")?;
            let rec = live_map.get(&target_id).unwrap().clone();
            let dst = auth
                .profile
                .workspace
                .join(rec.live_path.replace('/', "\\"));
            ensure!(
                absent(&dst).is_ok(),
                "file is still present on disk; logical delete requires confirmed absence"
            );
            let (mut residents, _) = scan_workspace_census(&auth)?;
            ensure!(
                !residents
                    .iter()
                    .any(|r| r.physical_id == rec.source.physical_id),
                "file physical FileID moved to another path; review rename/move instead of delete"
            );
            // Verify all other prior live entries remain intact!
            for (oid, other) in &live_map {
                if oid == &target_id {
                    continue;
                }
                ensure!(
                    residents.iter().any(|r| {
                        r.rel_path == other.live_path
                            && r.physical_id == other.source.physical_id
                            && r.bytes == other.source.bytes
                            && r.digest == other.source.digest
                    }),
                    "another tracked file changed/missing; resolve one scope transition at a time"
                );
            }
            live_map.remove(&target_id);
            tombstones.insert(
                target_id.clone(),
                TombstoneRecord {
                    logical_id: target_id,
                    last_live_path: rec.live_path,
                    folder: rec.folder,
                    recipe: rec.recipe,
                    prior_source: rec.source,
                    prior_anchor: rec.anchor,
                    deleted_generation: cur_gen + 1,
                    reason: "explicit_logical_delete".to_owned(),
                    nonce: fresh_id()?,
                    superseded_by: None,
                },
            );
            commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "confirm_logical_delete_tombstone",
                PackCommitOp::MetadataOnly,
                live_map,
                tombstones,
                &mut residents,
                #[cfg(test)]
                0,
            )?;
        }
        "restore-tombstone" => {
            let target_id = tombstones
                .iter()
                .find(|(id, t)| {
                    *id == target_id_or_path
                        || t.last_live_path.eq_ignore_ascii_case(target_id_or_path)
                })
                .map(|(id, _)| id.clone())
                .context("target tombstone not found in historical tombstones")?;
            let tomb = tombstones.get(&target_id).unwrap().clone();
            ensure!(
                !live_map
                    .values()
                    .any(|r| r.live_path.eq_ignore_ascii_case(&tomb.last_live_path)),
                "restore destination path is currently occupied in live catalog"
            );
            let dst = auth
                .profile
                .workspace
                .join(tomb.last_live_path.replace('/', "\\"));
            let bytes = immutable_pack::read_bound_data_record(
                &session.base,
                &binding_id,
                tomb.prior_anchor.pack_manifest_generation,
                &tomb.prior_anchor.sealed_manifest_digest,
                &tomb.prior_anchor.entry,
                &tomb.prior_anchor.pack,
                &codec,
                || auth.current(),
            )?;
            ensure!(
                bytes.len() as u64 == tomb.prior_source.bytes
                    && hash(&bytes) == tomb.prior_source.digest,
                "retained historical pack record integrity mismatch"
            );
            if absent(&dst).is_ok() {
                if let Some(parent) = dst.parent() {
                    if !parent.exists() {
                        fs::create_dir_all(parent)?;
                    }
                }
                write_once(&dst, &bytes)?;
            } else {
                // Verify returned candidate on disk matches exact bytes/digest!
                let mut f = open_resident_source(&dst)?;
                let mut on_disk = Vec::new();
                (&mut f)
                    .take(tomb.prior_source.bytes + 1)
                    .read_to_end(&mut on_disk)?;
                ensure!(
                    on_disk == bytes,
                    "occupied destination file differs from tombstoned record; restore refused"
                );
            }
            let new_pid = security::identity(&dst, false)?;
            let mut restored_source = tomb.prior_source.clone();
            restored_source.path = tomb.last_live_path.clone();
            restored_source.physical_id = new_pid;
            tombstones.remove(&target_id);
            live_map.insert(
                target_id.clone(),
                LiveRecord {
                    logical_id: target_id,
                    live_path: tomb.last_live_path,
                    folder: tomb.folder,
                    recipe: tomb.recipe,
                    source: restored_source,
                    anchor: tomb.prior_anchor,
                },
            );
            let (mut residents, _) = scan_workspace_census(&auth)?;
            commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "restore_from_tombstone",
                PackCommitOp::MetadataOnly,
                live_map,
                tombstones,
                &mut residents,
                #[cfg(test)]
                0,
            )?;
        }
        "approve-cross-move" => {
            let target_id = live_map
                .iter()
                .find(|(id, r)| {
                    *id == target_id_or_path
                        || r.live_path.eq_ignore_ascii_case(target_id_or_path)
                })
                .map(|(id, _)| id.clone())
                .context("target entry for cross-directory/cross-rule move not found")?;
            let prior = live_map.get(&target_id).unwrap().clone();
            let (mut residents, folder_ids) = scan_workspace_census(&auth)?;
            let moved_idx = residents
                .iter()
                .position(|r| r.physical_id == prior.source.physical_id)
                .context("moved file physical FileID not present in workspace")?;
            ensure!(
                residents[moved_idx].folder != prior.folder
                    || residents[moved_idx].recipe != prior.recipe,
                "file did not cross directory or rule scope"
            );
            let dest_folder = residents[moved_idx].folder.clone();
            let dest_recipe = residents[moved_idx].recipe;
            let dest_fid = folder_ids
                .get(&dest_folder)
                .context("destination folder id")?
                .clone();
            let dir_hash = live_map
                .values()
                .find(|p| p.folder == dest_folder && p.recipe == dest_recipe && p.logical_id != target_id)
                .map(|p| p.anchor.entry.identity.directory_id.clone())
                .unwrap_or_else(|| {
                    hash(format!("packed-desktop-directory/{binding_id}/{dest_fid}").as_bytes())
                });
            let parent_hash = hash(format!("packed-desktop-parent/{binding_id}").as_bytes());
            let placement = live_map
                .values()
                .find(|p| p.folder == dest_folder && p.recipe == dest_recipe && p.logical_id != target_id)
                .map(|p| p.anchor.entry.placement.clone())
                .unwrap_or(Placement {
                    parent_id: parent_hash,
                    temperature: 1,
                });

            // Find another new file in `dest_folder` OR relocate an unchanged live sibling in `dest_folder` to form a >=2-record pack!
            let fresh_peer_idx = (0..residents.len()).find(|&i| {
                i != moved_idx
                    && residents[i].folder == dest_folder
                    && !live_map
                        .values()
                        .any(|lr| lr.source.physical_id == residents[i].physical_id)
            });

            let builder = PackBuilder::new(
                auth.profile.repository.join("stage"),
                auth.profile.target_bytes,
            )?;
            let new_moved_id = fresh_id()?;
            let moved_bytes = residents[moved_idx].read_verified_bytes()?;
            let mr = &residents[moved_idx];
            let moved_enc = immutable_pack::prepare_scoped(
                new_moved_id.clone(),
                mr.digest.clone(),
                1,
                dest_recipe.policy_revision(),
                binding_id.clone(),
                dir_hash.clone(),
                placement.clone(),
                Domain::Data,
                dest_recipe.format,
                dest_recipe.encrypted,
                dest_recipe.encrypted.then_some(1),
                &moved_bytes,
                &codec,
            )?;
            let moved_witness = SourceWitness {
                logical_id: new_moved_id.clone(),
                path: mr.rel_path.clone(),
                physical_id: mr.physical_id.clone(),
                bytes: mr.bytes,
                digest: mr.digest.clone(),
            };
            let moved_meta = (
                new_moved_id.clone(),
                mr.rel_path.clone(),
                mr.folder.clone(),
                dest_recipe,
                moved_witness,
            );

            let peer_idx = fresh_peer_idx.context(
                "destination directory needs at least one peer new file to form a >=2-record Data Pack; singleton cross-rule move remains safely held",
            )?;
            let peer_bytes = residents[peer_idx].read_verified_bytes()?;
            let pr = &residents[peer_idx];
            let peer_id = fresh_id()?;
            let peer_enc = immutable_pack::prepare_scoped(
                peer_id.clone(),
                pr.digest.clone(),
                1,
                dest_recipe.policy_revision(),
                binding_id.clone(),
                dir_hash,
                placement,
                Domain::Data,
                dest_recipe.format,
                dest_recipe.encrypted,
                dest_recipe.encrypted.then_some(1),
                &peer_bytes,
                &codec,
            )?;
            let peer_witness = SourceWitness {
                logical_id: peer_id.clone(),
                path: pr.rel_path.clone(),
                physical_id: pr.physical_id.clone(),
                bytes: pr.bytes,
                digest: pr.digest.clone(),
            };
            let peer_meta = (
                peer_id,
                pr.rel_path.clone(),
                pr.folder.clone(),
                dest_recipe,
                peer_witness,
            );

            let (stages, entries) = builder.build(
                Domain::Data,
                &[moved_enc, peer_enc],
                GroupMode::Directory,
                &codec,
            )?;
            ensure!(
                stages.len() == 1 && entries.len() == 2,
                "cross-rule move pair must fit in one Data Pack"
            );

            live_map.remove(&target_id);
            tombstones.insert(
                target_id.clone(),
                TombstoneRecord {
                    logical_id: target_id,
                    last_live_path: prior.live_path,
                    folder: prior.folder,
                    recipe: prior.recipe,
                    prior_source: prior.source,
                    prior_anchor: prior.anchor,
                    deleted_generation: cur_gen + 1,
                    reason: "cross_scope_move_superseded".to_owned(),
                    nonce: fresh_id()?,
                    superseded_by: Some(new_moved_id),
                },
            );
            let metas = vec![moved_meta, peer_meta];
            commit_desktop_generation(
                &auth,
                &session,
                &key,
                &codec,
                cur_gen,
                &cur_ch,
                &cur_bh,
                &cur_manifest,
                "approve_cross_directory_or_rule_move",
                PackCommitOp::Append {
                    stages: &stages,
                    entries,
                    meta: &metas,
                },
                live_map,
                tombstones,
                &mut residents,
                #[cfg(test)]
                0,
            )?;
        }
        _ => unreachable!(),
    }

    drop(session);
    drop(auth);
    desktop_run_pass_bound(state,false,true,master,family.clone())
}

pub fn desktop_read_with_master(
    state: &Path,
    path_or_id: &str,
    output: &Path,
    generation: Option<u64>,
    from_tombstone: bool,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_read_bound(state,path_or_id,output,generation,from_tombstone,execute,master,None)
}
fn desktop_read_bound(
    state: &Path,
    path_or_id: &str,
    output: &Path,
    generation: Option<u64>,
    from_tombstone: bool,
    execute: bool,
    master: &str,
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(execute, "marker2 desktop read requires --execute");
    let (auth, key) = DesktopAuthority::open_bound(state, master,family.clone())?;
    ensure!(
        [
            &auth.profile.workspace,
            &auth.profile.state,
            &auth.profile.repository,
            &auth.profile.control_root
        ]
        .iter()
        .all(|r| disjoint(r, output)),
        "marker2 cold-read output overlaps workspace/state/repository/control"
    );
    if let Some(op) = output.parent() {
        if !op.exists() {
            let op_new = security::new_path(op)?;
            security::create_private(&op_new)?;
        }
    }
    let output = security::new_path(output)?;
    let out_parent = RootLease::open(output.parent().context("output parent")?)?;
    let codec = AnyDataCodec::new(master, &auth.profile)?;
    let session = FreshPackedCatalog::open(
        &auth.profile.repository,
        auth.profile.public.binding.clone(),
        &auth.profile.public.repo_id,
        &auth,
        &key,
    )?;
    let binding_id = session.base.pack_binding()?;
    let target_gen = match generation {
        Some(g) => g,
        None => repository::latest(&session.catalog_dir())?,
    };
    ensure!(target_gen > 0, "no committed marker2 catalog generation");
    let c_wire = read_held(&repository::gen(&session.catalog_dir(), target_gen))?;
    let cat: DesktopCatalog =
        key.open(DESKTOP_CATALOG_DOMAIN, &target_gen.to_string(), &c_wire)?;
    let ch = hash(&c_wire);

    let (logical_id, display_path, expected_bytes, expected_digest, anchor) = if from_tombstone {
        let t = cat
            .tombstones
            .values()
            .find(|t| {
                t.logical_id == path_or_id || t.last_live_path.eq_ignore_ascii_case(path_or_id)
            })
            .context("requested tombstone not found in authenticated catalog")?;
        (
            t.logical_id.clone(),
            t.last_live_path.clone(),
            t.prior_source.bytes,
            t.prior_source.digest.clone(),
            t.prior_anchor.clone(),
        )
    } else {
        let r = cat
            .live_entries
            .values()
            .find(|r| r.logical_id == path_or_id || r.live_path.eq_ignore_ascii_case(path_or_id))
            .context("requested live file not found in authenticated catalog")?;
        (
            r.logical_id.clone(),
            r.live_path.clone(),
            r.source.bytes,
            r.source.digest.clone(),
            r.anchor.clone(),
        )
    };

    let bytes = immutable_pack::read_bound_data_record(
        &session.base,
        &binding_id,
        anchor.pack_manifest_generation,
        &anchor.sealed_manifest_digest,
        &anchor.entry,
        &anchor.pack,
        &codec,
        || auth.current(),
    )?;
    // read_bound_data_record authenticated this exact entry and checked its plaintext digest.
    let blake3_hex = &anchor.entry.identity.plain_digest;
    ensure!(
        bytes.len() as u64 == expected_bytes && *blake3_hex == expected_digest,
        "marker2 cold-read content integrity mismatch"
    );
    out_parent.verify()?;
    absent(&output)?;
    let mut f = security::open_move_locked(&output, true)?;
    security::private_file_locked(&f)?;
    let out_fid = security::locked_id(&f)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    f.seek(SeekFrom::Start(0))?;
    let mut got = Vec::new();
    (&mut f).take(bytes.len() as u64 + 1).read_to_end(&mut got)?;
    security::locked_path_matches(&f, &output)?;
    ensure!(
        got == bytes && security::locked_id(&f)? == out_fid,
        "marker2 cold-read output write verification failed"
    );
    out_parent.verify()?;
    auth.current()?;

    Ok(serde_json::json!({
        "schema": 1,
        "mode": "marker2_desktop_readback",
        "status": "verified_readback",
        "repository_id": auth.profile.public.repo_id,
        "catalog_generation": target_gen,
        "catalog_seal_digest": ch,
        "pack_id": anchor.pack.id,
        "pack_manifest_generation": anchor.pack_manifest_generation,
        "sealed_manifest_digest": anchor.sealed_manifest_digest,
        "offset": anchor.entry.offset,
        "stored_len": anchor.entry.stored_len,
        "path": display_path,
        "origin_path": anchor.origin_path,
        "logical_id": logical_id,
        "logical_revision": anchor.entry.identity.logical_revision,
        "bytes": bytes.len(),
        "blake3": blake3_hex,
        "from_tombstone": from_tombstone,
        "output": output,
        "output_file_id": out_fid
    }))
}

fn sharing_violation(error: &anyhow::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| io.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
    })
}

pub fn desktop_daemon_with_master(
    state: &Path,
    interval_ms: Option<u64>,
    max_cycles: Option<u32>,
    execute: bool,
    master: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    desktop_daemon_bound(state,interval_ms,max_cycles,execute,master,None)
}
fn desktop_daemon_bound(
    state: &Path,
    interval_ms: Option<u64>,
    max_cycles: Option<u32>,
    execute: bool,
    master: &str,
    family:Option<std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(execute, "marker2 desktop daemon requires --execute");
    let (_, key, profile, _, prof_id, prof_digest) =
        DesktopAuthority::read_public_bound(state, master,family.as_deref())?;

    let claim = fresh_id()?;
    // Held for the lifetime of this background owner process.
    let mut daemon_lock;
    // Check control state before claiming: NEVER implicitly restart a Stopped task!
    {
        let ctrl = ControlBoundary::open(
            &key,
            &profile.control_root,
            &profile.state_id,
            &profile.workspace_id,
            &profile.repository_id,
            &profile.public_file_id,
            &prof_id,
            &prof_digest,
        )?;
        // Status checks probe this lock while holding the control lock. Taking it
        // under the same lock keeps a probe from looking like a second owner.
        let daemon_lock_path = profile.control_root.join("daemon-owner.lock");
        daemon_lock = security::existing_exclusive_lock(&daemon_lock_path)
            .context("marker2 background owner is already running for this profile")?;
        security::private_file_locked(&daemon_lock)?;
        let mut dmark = Vec::new();
        (&mut daemon_lock)
            .take(DAEMON_LOCK_BYTES.len() as u64 + 1)
            .read_to_end(&mut dmark)?;
        ensure!(dmark == DAEMON_LOCK_BYTES, "daemon owner lock marker invalid");
        let (mut obs, prev) = ctrl.verify_ledger_and_observation()?;
        if let Some(ms) = interval_ms {
            obs.interval_ms = ms.clamp(1000, 3_600_000);
            ctrl.save_observation(&obs)?;
        }
        if obs.phase == ControlPhase::StopRequested {
            let (obs, _) = ctrl.append_event(obs, &prev, ControlKind::ObserveStop, None)?;
            return Ok(format_status_json(&profile, &obs, false, None, None));
        }
        if obs.phase == ControlPhase::Stopped || obs.sticky_stop {
            // Sticky stop: refuse implicit restart!
            return Ok(format_status_json(&profile, &obs, false, None, None));
        }
        if obs.phase == ControlPhase::PauseRequested {
            let (mut obs, _) = ctrl.append_event(obs, &prev, ControlKind::ObservePause, None)?;
            obs.active_claim = Some(claim.clone());
            obs.active_pid = Some(std::process::id());
            ctrl.save_observation(&obs)?;
        } else if obs.phase == ControlPhase::Paused {
            obs.active_claim = Some(claim.clone());
            obs.active_pid = Some(std::process::id());
            ctrl.save_observation(&obs)?;
        } else {
            ctrl.append_event(obs, &prev, ControlKind::Claim, Some(claim.clone()))?;
        }
    }

    let mut cycles = 0u32;
    // After failed passes, wait 1 s, then twice as long each time up to the
    // interval. Only a newer wake ends the wait early.
    let mut retry: Option<(u64, u64)> = None;
    let mut backoff_ms = 1_000u64;
    loop {
        if let Some(f)=&family{f.verify_layout_scope(&profile.workspace,&profile.state,&profile.repository)?;}
        let should_run;
        let (interval_ms, wake_counter);
        {
            let ctrl = match ControlBoundary::open(
                &key,
                &profile.control_root,
                &profile.state_id,
                &profile.workspace_id,
                &profile.repository_id,
                &profile.public_file_id,
                &prof_id,
                &prof_digest,
            ) {
                Ok(ctrl) => ctrl,
                // A long status read holds the control lock; keep running.
                Err(e) if sharing_violation(&e) => {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (mut obs, prev) = ctrl.verify_ledger_and_observation()?;
            if obs.phase == ControlPhase::StopRequested {
                let (obs, _) = ctrl.append_event(obs, &prev, ControlKind::ObserveStop, None)?;
                drop(daemon_lock);
                return Ok(format_status_json(&profile, &obs, false, None, None));
            }
            if obs.phase == ControlPhase::Stopped || obs.sticky_stop {
                drop(daemon_lock);
                return Ok(format_status_json(&profile, &obs, false, None, None));
            }
            if obs.phase == ControlPhase::PauseRequested {
                obs = ctrl.append_event(obs, &prev, ControlKind::ObservePause, None)?.0;
            }
            let saved = obs.clone();
            obs.active_claim = Some(claim.clone());
            obs.active_pid = Some(std::process::id());
            let now = now_ms();
            should_run = obs.phase == ControlPhase::Running
                && (obs.wake_counter > obs.observed_wake_counter
                    || obs.next_wake_at_ms.is_none_or(|due| now >= due))
                && retry.is_none_or(|(due, wakes)| now >= due || obs.wake_counter > wakes);
            if obs.phase == ControlPhase::Running && obs.next_wake_at_ms.is_none() {
                obs.next_wake_at_ms = Some(now.saturating_add(obs.interval_ms));
            }
            // This loop polls for control requests five times a second. An
            // unchanged observation must not cost a durable write each time.
            if obs != saved {
                ctrl.save_observation(&obs)?;
            }
            (interval_ms, wake_counter) = (obs.interval_ms, obs.wake_counter);
        }

        if should_run {
            match desktop_run_pass_bound(state,true,true,master,family.clone()) {
                Ok(_) => {
                    retry = None;
                    backoff_ms = 1_000;
                    cycles = cycles.saturating_add(1);
                    if max_cycles.is_some_and(|max| cycles >= max) {
                        break;
                    }
                }
                Err(e) => {
                    if max_cycles.is_some() {
                        return Err(e);
                    }
                    retry = Some((now_ms().saturating_add(backoff_ms.min(interval_ms)), wake_counter));
                    backoff_ms = backoff_ms.saturating_mul(2).min(interval_ms);
                }
            }
        } else if max_cycles.is_some_and(|max| cycles >= max) {
            break;
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    drop(daemon_lock);
    desktop_status_bound(state,master,family.clone())
}

/// P2 typed proof entry point for multi-generation marker2 Desktop profiles.
struct DesktopSelectedOwner<'a, 'b> {
    session: &'a FreshPackedCatalog<'b, DesktopAuthority>,
    cat_gen: u64,
    cat_digest: String,
    base_digest: String,
    live_path: String,
    anchor: PackedDataAnchorSuccessor,
}

impl PackedCatalogReadOwner for DesktopSelectedOwner<'_, '_> {
    fn current_selected(&self) -> Result<Option<SelectedPackedCatalogObservation>> {
        self.session.guard()?;
        ensure!(
            repository::latest(&self.session.catalog_dir())? == self.cat_gen,
            "marker2 desktop catalog head changed"
        );
        Ok(Some(SelectedPackedCatalogObservation {
            catalog_generation: self.cat_gen,
            catalog_seal_digest: self.cat_digest.clone(),
            baseline_seal_digest: self.base_digest.clone(),
            owner_incarnation: self.session.incarnation.clone(),
            live_path: self.live_path.clone(),
            anchor: self.anchor.clone(),
        }))
    }
}

pub fn with_current_desktop_layout<T>(
    state: &Path,
    path: &str,
    master: &str,
    use_proof: impl FnOnce(&layout::CurrentPackedLayoutProof<'_>, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<T> {
    let _ = split_folder_leaf(path)?;
    let (auth, key) = DesktopAuthority::open(state, master)?;
    let codec = AnyDataCodec::new(master, &auth.profile)?;
    let session = FreshPackedCatalog::open(
        &auth.profile.repository,
        auth.profile.public.binding.clone(),
        &auth.profile.public.repo_id,
        &auth,
        &key,
    )?;
    let (cur_gen, cur_ch, cur_bh, _, live_map, _) =
        match load_prior_state(&auth, &session, &key, &codec)? {
            Ok(t) => t,
            Err(_) => anyhow::bail!("marker2 desktop layout proof unavailable while retained attempt exists"),
        };
    ensure!(cur_gen > 0, "marker2 desktop catalog empty");
    let rec = live_map
        .values()
        .find(|r| r.live_path == path)
        .context("marker2 desktop path is not a live packed record (singleton, tombstoned, or unselected)")?;
    let owner = DesktopSelectedOwner {
        session: &session,
        cat_gen: cur_gen,
        cat_digest: cur_ch,
        base_digest: cur_bh,
        live_path: rec.live_path.clone(),
        anchor: rec.anchor.clone(),
    };
    let live_anchors: Vec<(String, PackedDataAnchorSuccessor)> = live_map
        .values()
        .map(|r| (r.live_path.clone(), r.anchor.clone()))
        .collect();
    layout::with_live_proof(
        &session,
        &owner,
        &codec,
        &auth.profile.workspace,
        &auth.profile.workspace_id,
        &auth.profile_digest,
        &rec.source,
        &live_anchors,
        use_proof,
    )
}

pub(crate) fn cli_desktop_init_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,target_bytes:usize,format:Format,encrypted:bool,folder_rules:Option<&str>,interval_ms:u64,execute:bool)->Result<serde_json::Value>{
    preflight.require_selected_creation()?;ensure!(execute,"marker2 desktop init execute");let m=master_from_env()?;
    let state=preflight.state().join("managed-layout");let workspace=preflight.root().to_path_buf();let repository=preflight.repository().to_path_buf();
    desktop_init_bound(&state,&workspace,&repository,target_bytes,format,encrypted,folder_rules,interval_ms,execute,&m,Some(preflight))
}
pub(crate) fn cli_desktop_status_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_status_bound(&state,&m,Some(family))
}
pub(crate) fn cli_desktop_control_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_control_bound(&state,action,execute,&m,Some(family))
}
pub(crate) fn cli_desktop_run_once_registered(family:crate::managed_local_profile::ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_run_pass_bound(&state,false,execute,&m,Some(family))
}
pub(crate) fn cli_desktop_daemon_registered(family:crate::managed_local_profile::ManagedFamilyLease,interval_ms:Option<u64>,max_cycles:Option<u32>,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_daemon_bound(&state,interval_ms,max_cycles,execute,&m,Some(family))
}
pub(crate) fn cli_desktop_resolve_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,target:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_resolve_bound(&state,action,target,execute,&m,Some(family))
}
pub(crate) fn cli_desktop_read_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,generation:Option<u64>,from_tombstone:bool,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;
    let state=family.existing_layout()?;let family=std::sync::Arc::new(family);let m=master_from_env()?;
    desktop_read_bound(&state,path,output,generation,from_tombstone,execute,&m,Some(family))
}
// CLI entry wrappers reading CLOUDSYNC_MANAGED_MASTER once from sterile child env.
pub(crate) fn cli_desktop_init(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    target_bytes: usize,
    format: Format,
    encrypted: bool,
    folder_rules: Option<&str>,
    interval_ms: u64,
    execute: bool,
) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_init_with_master(
        state,
        workspace,
        repository,
        target_bytes,
        format,
        encrypted,
        folder_rules,
        interval_ms,
        execute,
        &m,
    )
}

pub(crate) fn cli_desktop_status(state: &Path) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_status_with_master(state, &m)
}

pub(crate) fn cli_desktop_control(
    state: &Path,
    action: &str,
    execute: bool,
) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_control_with_master(state, action, execute, &m)
}

pub(crate) fn cli_desktop_run_once(state: &Path, execute: bool) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_run_pass_with_master(state, false, execute, &m)
}

pub(crate) fn cli_desktop_daemon(
    state: &Path,
    interval_ms: Option<u64>,
    max_cycles: Option<u32>,
    execute: bool,
) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_daemon_with_master(state, interval_ms, max_cycles, execute, &m)
}

pub(crate) fn cli_desktop_resolve(
    state: &Path,
    action: &str,
    target: &str,
    execute: bool,
) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_resolve_with_master(state, action, target, execute, &m)
}

pub(crate) fn cli_desktop_read(
    state: &Path,
    path: &str,
    output: &Path,
    generation: Option<u64>,
    from_tombstone: bool,
    execute: bool,
) -> Result<serde_json::Value> {
    let m = master_from_env()?;
    desktop_read_with_master(state, path, output, generation, from_tombstone, execute, &m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker2_desktop_auto_pack_singleton_restart_replacement_conflict_move_delete_restore_and_fault_boundaries(
    ) -> Result<()> {
        let root = tempfile::Builder::new()
            .prefix("p3-m2-desktop-")
            .tempdir()?
            .keep()
            .canonicalize()?;
        let ws = root.join("workspace");
        let docs = ws.join("Docs");
        let raw_notes = ws.join("RawNotes");
        let state_parent = root.join("state-parent");
        let state = state_parent.join("state-1");
        let repo_parent = root.join("repo-parent");
        let repo = repo_parent.join("repo");
        let out_dir = root.join("cold-out");
        for p in [&ws, &docs, &raw_notes, &state_parent, &state, &repo_parent, &out_dir] {
            security::create_private(p)?;
        }
        let master = "synthetic-p3-marker2-desktop-master-key";

        // 1. Initialize marker2 desktop workspace with 8 MiB target, default Zstd+Crypt, and RawNotes=raw rule.
        let init = desktop_init_with_master(
            &state,
            &ws,
            &repo,
            8 * 1024 * 1024,
            Format::Zstd,
            true,
            Some("Docs=zstd+crypt;RawNotes=raw"),
            5000,
            true,
            master,
        )?;
        assert_eq!(init["mode"], "marker2_enrollment_review");
        assert_eq!(init["ordinary_v1_activated"], false);
        assert!(!init.to_string().contains(master));
        // Ordinary V1 repository open MUST fail!
        let fake_binding = Binding::new("local", "v1", "v1").unwrap();
        assert!(LocalManagedRepository::open(&repo, fake_binding, &hash(b"x"), &{
            struct Dummy;
            impl Authority for Dummy {}
            Dummy
        })
        .is_err());

        // 2. Singleton in Docs: run pass twice (simulating restart) -> zero stage files, zero catalog gen, visible pending_singletons!
        let stage_files = || -> Result<usize> {
            Ok(fs::read_dir(repo.join("stage"))?.count())
        };
        write_once(&docs.join("only_one.txt"), b"singleton small file waiting for peer")?;
        for _ in 0..2 {
            let st = desktop_run_pass_with_master(&state, false, true, master)?;
            assert_eq!(st["catalog_generation"], 0);
            assert_eq!(st["pack_count"], 0);
            assert_eq!(st["pending_singletons"].as_array().unwrap().len(), 1);
            assert_eq!(st["pending_singletons"][0]["path"], "Docs/only_one.txt");
            assert_eq!(stage_files()?, 0);
            assert!(with_current_desktop_layout(&state, "Docs/only_one.txt", master, |_, _| Ok(())).is_err());
        }

        // 3. Add two more small files in Docs (3 files total -> 1 pack of 3 files, Gen 1)!
        let b2 = vec![b'B'; 12_000];
        let b3 = vec![b'C'; 15_000];
        write_once(&docs.join("second.bin"), &b2)?;
        write_once(&docs.join("third.bin"), &b3)?;
        let st1 = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st1["catalog_generation"], 1);
        assert_eq!(st1["pack_count"], 1);
        assert_eq!(st1["live_files"], 3);
        assert_eq!(st1["pending_singletons"].as_array().unwrap().len(), 0);
        // Verify P2 live layout proof succeeds for packed item!
        with_current_desktop_layout(&state, "Docs/second.bin", master, |proof, recheck| {
            assert!(proof.actual_pack());
            assert_eq!(proof.pack_members(), 3);
            assert_eq!(proof.catalog_generation(), 1);
            recheck()
        })?;

        // 4. Same-FileID modification of Docs/second.bin -> automatic relocation of verified unchanged sibling (Gen 2)!
        let orig_fid = security::identity(&docs.join("second.bin"), false)?;
        let b2_v2 = vec![b'Z'; 14_500];
        {
            let mut f = fs::OpenOptions::new().write(true).truncate(true).open(docs.join("second.bin"))?;
            f.write_all(&b2_v2)?;
            f.sync_all()?;
        }
        assert_eq!(security::identity(&docs.join("second.bin"), false)?, orig_fid);
        let st2 = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st2["catalog_generation"], 2);
        assert_eq!(st2["last_pass_status"], "committed_replacement_pair");
        let cold_v2 = desktop_read_with_master(
            &state,
            "Docs/second.bin",
            &out_dir.join("second-v2.bin"),
            None,
            false,
            true,
            master,
        )?;
        assert_eq!(cold_v2["logical_revision"], 2);
        assert_eq!(fs::read(out_dir.join("second-v2.bin"))?, b2_v2);
        // Historical Gen 1 cold read MUST still return original b2!
        let cold_v1 = desktop_read_with_master(
            &state,
            "Docs/second.bin",
            &out_dir.join("second-v1.bin"),
            Some(1),
            false,
            true,
            master,
        )?;
        assert_eq!(cold_v1["logical_revision"], 1);
        assert_eq!(fs::read(out_dir.join("second-v1.bin"))?, b2);

        // 5. Same-name NEW physical FileID conflict -> strictly refused & visible!
        let parked_third = root.join("parked-third-orig");
        fs::rename(docs.join("third.bin"), &parked_third)?;
        write_once(&docs.join("third.bin"), b"impostor new physical file at occupied path")?;
        let st_conflict = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st_conflict["catalog_generation"], 2);
        assert_eq!(st_conflict["issues"][0]["kind"], "same_name_new_file_id_conflict");
        // Restore original physical file -> conflict clears!
        fs::remove_file(docs.join("third.bin"))?;
        fs::rename(&parked_third, docs.join("third.bin"))?;
        let st_clean = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st_clean["issues"].as_array().unwrap().len(), 0);

        // 6. Same-directory rename (Docs/second.bin -> Docs/second-renamed.bin, Docs/third.bin -> Docs/third-renamed.bin) -> Gen 3 lossless namespace update!
        fs::rename(docs.join("second.bin"), docs.join("second-renamed.bin"))?;
        fs::rename(docs.join("third.bin"), docs.join("third-renamed.bin"))?;
        let st3 = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st3["catalog_generation"], 3);
        assert_eq!(st3["pack_manifest_generation"], 2); // zero new pack write!
        with_current_desktop_layout(&state, "Docs/second-renamed.bin", master, |proof, recheck| {
            assert!(proof.actual_pack());
            assert_eq!(proof.pack_members(), 2);
            recheck()
        })?;
        // Sole remaining live member in Pack 1 must fail closed (<2 live same-pack members).
        assert!(with_current_desktop_layout(&state, "Docs/third-renamed.bin", master, |_, _| Ok(())).is_err());

        // 7. Missing file -> recoverable HOLD (no pack deleted!) -> recover-missing -> confirm-delete -> restore-tombstone!
        fs::remove_file(docs.join("only_one.txt"))?;
        let st_del_hold = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st_del_hold["catalog_generation"], 3);
        assert_eq!(st_del_hold["issues"][0]["kind"], "missing_source_delete_hold");

        // 7a. Recover missing directly from immutable pack!
        let st_rec = desktop_resolve_with_master(&state, "recover-missing", "Docs/only_one.txt", true, master)?;
        assert_eq!(st_rec["issues"].as_array().unwrap().len(), 0);
        assert_eq!(fs::read(docs.join("only_one.txt"))?, b"singleton small file waiting for peer");

        // 7b. Delete again -> confirm logical delete (Tombstone, Gen 5) -> restore from Tombstone (Gen 6)!
        fs::remove_file(docs.join("only_one.txt"))?;
        let st_tomb = desktop_resolve_with_master(&state, "confirm-delete", "Docs/only_one.txt", true, master)?;
        assert_eq!(st_tomb["tombstone_count"], 1);
        assert_eq!(st_tomb["live_files"], 2);
        let st_rest = desktop_resolve_with_master(&state, "restore-tombstone", "Docs/only_one.txt", true, master)?;
        assert_eq!(st_rest["tombstone_count"], 0);
        assert_eq!(st_rest["live_files"], 3);
        assert_eq!(fs::read(docs.join("only_one.txt"))?, b"singleton small file waiting for peer");

        // 8. Cross-directory / cross-rule move (Docs/only_one.txt [zstd+crypt] -> RawNotes/only_one.txt [raw])!
        fs::rename(docs.join("only_one.txt"), raw_notes.join("only_one.txt"))?;
        let st_move_hold = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st_move_hold["issues"][0]["kind"], "cross_scope_move_pending");
        // Add peer in RawNotes so destination forms a >=2-item raw pack, then approve cross-rule move!
        write_once(&raw_notes.join("peer_raw.txt"), b"plain peer in RawNotes")?;
        let st_moved = desktop_resolve_with_master(&state, "approve-cross-move", "Docs/only_one.txt", true, master)?;
        assert_eq!(st_moved["issues"].as_array().unwrap().len(), 0);
        assert_eq!(st_moved["live_files"], 4);
        assert_eq!(st_moved["tombstone_count"], 1); // old zstd+crypt anchor preserved in history!
        let cold_moved = desktop_read_with_master(
            &state,
            "RawNotes/only_one.txt",
            &out_dir.join("moved-raw.txt"),
            None,
            false,
            true,
            master,
        )?;

        assert_eq!(cold_moved["blake3"], hash(b"singleton small file waiting for peer"));

        // 9. Persistent Control Boundary: Enable -> Pause -> confirmed Paused (blocks pass) -> Resume -> Stop (sticky across restarts)!
        let c_en = desktop_control_with_master(&state, "enable", true, master)?;
        assert_eq!(c_en["control_phase"], "running");
        assert!(c_en["next_wake_at_ms"].is_u64());
        let c_pa = desktop_control_with_master(&state, "pause", true, master)?;
        assert_eq!(c_pa["control_phase"], "paused");
        assert_eq!(c_pa["pause_confirmed"], true);
        assert!(c_pa["next_wake_at_ms"].is_null());
        // Adding 2 new files while paused must NOT commit!
        write_once(&raw_notes.join("while_paused_1.txt"), b"paused 1")?;
        write_once(&raw_notes.join("while_paused_2.txt"), b"paused 2")?;
        let gen_before = c_pa["catalog_generation"].as_u64().unwrap();
        let st_while_paused = desktop_run_pass_with_master(&state, false, true, master)?;
        assert_eq!(st_while_paused["catalog_generation"], gen_before);
        // Resume -> commits!
        let c_re = desktop_control_with_master(&state, "resume", true, master)?;
        assert_eq!(c_re["control_phase"], "running");
        let st_resumed = desktop_run_pass_with_master(&state, true, true, master)?;
        assert_eq!(st_resumed["catalog_generation"], gen_before + 1);
        // Stop -> sticky! Resume & Wake must fail, daemon launch must NOT restart!
        let c_st = desktop_control_with_master(&state, "stop", true, master)?;
        assert_eq!(c_st["control_phase"], "stopped");
        assert_eq!(c_st["sticky_stop"], true);
        assert!(desktop_control_with_master(&state, "resume", true, master).is_err());
        assert!(desktop_control_with_master(&state, "wake", true, master).is_err());
        write_once(&raw_notes.join("after_stop_1.txt"), b"stopped 1")?;
        write_once(&raw_notes.join("after_stop_2.txt"), b"stopped 2")?;
        let d_stopped = desktop_daemon_with_master(&state, Some(1000), Some(1), true, master)?;
        assert_eq!(d_stopped["control_phase"], "stopped");
        assert_eq!(d_stopped["catalog_generation"], gen_before + 1);
        // Verify ZERO legacy V1 request files were ever created in state!
        for legacy in ["sync.request", "pause.request", "stop.request"] {
            assert!(absent(&state.join(legacy)).is_ok());
        }

        // 10. Crash / process-exit fault boundaries 1, 2, 3 -> zero duplicate writes on reopen!
        for fault in [1u8, 2, 3] {
            let froot = root.join(format!("fault-{fault}"));
            let fws = froot.join("w");
            let fdocs = fws.join("Docs");
            let fsp = froot.join("sp");
            let fst = fsp.join("s");
            let frp = froot.join("rp");
            let frepo = frp.join("r");
            for p in [&froot, &fws, &fdocs, &fsp, &fst, &frp] {
                security::create_private(p)?;
            }
            desktop_init_with_master(&fst, &fws, &frepo, 8 * 1024 * 1024, Format::Gzip, true, None, 5000, true, master)?;
            write_once(&fdocs.join("x.bin"), b"crash test x")?;
            write_once(&fdocs.join("y.bin"), b"crash test y")?;
            assert!(desktop_run_pass_inner(&fst, false, true, master, fault).is_err());
            let packs_after_crash = repository::latest(&frepo.join("pack-generations"))?;
            let cats_after_crash = repository::latest(&frepo.join("catalog-generations"))?;
            // Subsequent pass MUST hold without duplicating any pack or catalog write!
            let held = desktop_run_pass_with_master(&fst, false, true, master)?;
            assert_eq!(held["phase"], "hold");
            assert_eq!(repository::latest(&frepo.join("pack-generations"))?, packs_after_crash);
            assert_eq!(repository::latest(&frepo.join("catalog-generations"))?, cats_after_crash);
            if fault == 3 {
                // Boundary 3 (catalog committed, baseline missing) reconciles cleanly with zero pack/catalog writes!
                let rec_ok = desktop_resolve_with_master(&fst, "reconcile-committed-head", "", true, master)?;
                assert_eq!(rec_ok["catalog_generation"], 1);
                assert_eq!(rec_ok["live_files"], 2);
                assert_eq!(repository::latest(&frepo.join("pack-generations"))?, 1);
                assert_eq!(repository::latest(&frepo.join("catalog-generations"))?, 1);
            }
        }
        Ok(())
    }

    #[test]
    fn idle_daemon_polls_without_writing_its_observation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let base = root.path().canonicalize()?;
        let (ws, parent, repo_parent) = (base.join("workspace"), base.join("state-parent"), base.join("repo-parent"));
        let (docs, state) = (ws.join("Docs"), parent.join("state-1"));
        for p in [&ws, &docs, &parent, &state, &repo_parent] {
            security::create_private(p)?;
        }
        let master = "synthetic-idle-daemon-master-key";
        desktop_init_with_master(&state, &ws, &repo_parent.join("repo"), 8 * 1024 * 1024, Format::Zstd, true, None,
            3_600_000, true, master)?;
        write_once(&docs.join("a.txt"), b"first")?;
        write_once(&docs.join("b.txt"), b"second")?;
        desktop_control_with_master(&state, "enable", true, master)?;
        let worker = {
            let state = state.clone();
            std::thread::spawn(move || desktop_daemon_with_master(&state, None, None, true, master))
        };
        let result = (|| -> Result<()> {
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            // The pass really runs in the daemon.
            // A status read can lose the lock race with the daemon, so poll.
            while desktop_status_with_master(&state, master).map_or(true, |s| s["catalog_generation"] != 1) {
                ensure!(!worker.is_finished(), "daemon exited");
                ensure!(std::time::Instant::now() < deadline, "daemon never committed");
                std::thread::sleep(Duration::from_millis(100));
            }
            let (_, _, profile, _, _, _) = DesktopAuthority::read_public_shared(&state, master)?;
            let file = profile.control_root.join("observation.sealed");
            std::thread::sleep(Duration::from_millis(600));
            // Every save replaces the file, so its identity counts the writes.
            let before = security::identity(&file, false)?;
            std::thread::sleep(Duration::from_secs(2));
            ensure!(security::identity(&file, false)? == before, "idle daemon rewrote its observation");
            Ok(())
        })();
        // Control requests are still noticed while nothing is written.
        while let Err(e) = desktop_control_with_master(&state, "stop", true, master) {
            ensure!(sharing_violation(&e), "stop failed: {e:#}");
        }
        let end = worker.join().map_err(|_| anyhow::anyhow!("daemon panicked"))??;
        assert_eq!(end["control_phase"], "stopped");
        result
    }
}
