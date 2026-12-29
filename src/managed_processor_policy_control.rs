//! Production per-subfolder and per-file transparent preprocessor policy control,
//! durable sealed activation (`ProcessorActivationPointer` + `LocalProcessorPolicyStore`
//! + `LargeFileSplitPolicyV2`), active write-recipe resolution, and Explorer/Settings JSON CLI contract.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use crate::{
    large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitFormatV2, SplitRuleV2, SplitSettingV2},
    local_managed_repository::{
        catalog_canonical_digest, latest_control_generation, publish_control_generation,
        read_control_generation, ProcessorActivationPointer, ProcessorControlGrant,
        ProcessorControlReader,
    },
    processor_policy::{
        preview as resolve_preview_route, Compression as PCompression, Effective, Kind,
        LocalProcessorPolicyStore, ManagedWriteRecipe, NameMode, Patch, Policy, Preview, Rule,
    },
};

pub const DEFAULT_SPLIT_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_SPLIT_PART_BYTES: u64 = 256 * 1024 * 1024;
const EXPLORER_SPLIT_POLICY_FILE: &str = "explorer-split-policy-v2.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriBoolChoice {
    Inherit,
    On,
    Off,
}

impl TriBoolChoice {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "inherit" => Ok(Self::Inherit),
            "on" | "true" | "1" => Ok(Self::On),
            "off" | "false" | "0" => Ok(Self::Off),
            other => anyhow::bail!("invalid boolean override choice: {other:?}"),
        }
    }
    pub fn into_option(self) -> Option<bool> {
        match self {
            Self::Inherit => None,
            Self::On => Some(true),
            Self::Off => Some(false),
        }
    }
    pub fn from_option(value: Option<bool>) -> &'static str {
        match value {
            None => "inherit",
            Some(true) => "on",
            Some(false) => "off",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionChoice {
    Inherit,
    Set(PCompression),
}

impl CompressionChoice {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "inherit" => Ok(Self::Inherit),
            "off" | "raw" | "none" => Ok(Self::Set(PCompression::Off)),
            "gzip" => Ok(Self::Set(PCompression::Gzip)),
            "zstd" => Ok(Self::Set(PCompression::Zstd)),
            other => anyhow::bail!("invalid compression choice: {other:?}"),
        }
    }
    pub fn into_option(self) -> Option<PCompression> {
        match self {
            Self::Inherit => None,
            Self::Set(v) => Some(v),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitChoice {
    Inherit,
    Set(SplitSettingV2),
}

impl SplitChoice {
    pub fn parse(raw: &str, threshold_bytes: Option<u64>, part_bytes: Option<u64>) -> Result<Self> {
        let threshold = threshold_bytes.unwrap_or(DEFAULT_SPLIT_THRESHOLD_BYTES);
        let part = part_bytes.unwrap_or(DEFAULT_SPLIT_PART_BYTES);
        match raw.trim().to_ascii_lowercase().as_str() {
            "inherit" => Ok(Self::Inherit),
            "off" | "none" => Ok(Self::Set(SplitSettingV2::Off)),
            "rclone" | "rclone_simple_json" | "rclone-simple-json" => Ok(Self::Set(
                SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: threshold,
                    part_bytes: part,
                },
            )),
            "openlist" | "open_list_folder" | "open-list-folder" => Ok(Self::Set(
                SplitSettingV2::Configured {
                    format: SplitFormatV2::OpenListFolder,
                    threshold_bytes: threshold,
                    part_bytes: part,
                },
            )),
            other => anyhow::bail!("invalid split choice: {other:?}"),
        }
    }
}

pub fn parse_rule_kind(raw: &str) -> Result<Kind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "directory" | "dir" | "folder" => Ok(Kind::Directory),
        "file" => Ok(Kind::File),
        other => anyhow::bail!("invalid rule kind: {other:?}"),
    }
}

#[derive(Clone, Debug)]
pub struct ProcessorRuleEditInput {
    pub expected_revision: u64,
    pub expected_split_revision: u64,
    pub kind: Kind,
    pub path: String,
    pub compression: CompressionChoice,
    pub content_crypt: TriBoolChoice,
    pub self_preview: TriBoolChoice,
    pub split: SplitChoice,
}

#[derive(Clone, Debug)]
pub struct ProcessorDefaultEditInput {
    pub expected_revision: u64,
    pub expected_split_revision: u64,
    pub compression: PCompression,
    pub content_crypt: bool,
    pub self_preview: bool,
    pub split: SplitSettingV2,
}

fn compression_str(c: PCompression) -> &'static str {
    match c {
        PCompression::Off => "off",
        PCompression::Gzip => "gzip",
        PCompression::Zstd => "zstd",
    }
}

fn split_fields(s: SplitSettingV2) -> (&'static str, u64, u64) {
    match s {
        SplitSettingV2::Off => ("off", DEFAULT_SPLIT_THRESHOLD_BYTES, DEFAULT_SPLIT_PART_BYTES),
        SplitSettingV2::Configured { format, threshold_bytes, part_bytes } => (
            match format {
                SplitFormatV2::RcloneSimpleJson => "rclone_simple_json",
                SplitFormatV2::OpenListFolder => "open_list_folder",
            },
            threshold_bytes,
            part_bytes,
        ),
    }
}

fn preview_str(p: Preview) -> &'static str {
    match p {
        Preview::Provider => "provider",
        Preview::EncryptedSelfHosted => "encrypted_self_hosted",
        Preview::UnavailableMissingKey => "unavailable_missing_key",
    }
}

fn canonical_relative_rule_path(workspace_root: &Path, raw_input: &str) -> Result<(String, Option<(Kind, bool)>)> {
    let trimmed = raw_input.trim();
    ensure!(!trimmed.is_empty() && trimmed.len() <= 8192, "invalid processor rule path");
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        let root_canon = workspace_root.canonicalize().context("workspace root unavailable")?;
        let meta = fs::symlink_metadata(candidate).context("selected target does not exist")?;
        ensure!(!meta.file_type().is_symlink(), "reparse point or symlink target is not permitted");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(meta.file_attributes() & 0x400 == 0, "reparse point target is not permitted");
        }
        let target_canon = candidate.canonicalize().context("cannot canonicalize selected target")?;
        if target_canon == root_canon {
            return Ok((String::new(), Some((Kind::Directory, true))));
        }
        let rel = target_canon.strip_prefix(&root_canon).map_err(|_| anyhow::anyhow!("target path is outside workspace root"))?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            let s = comp.as_os_str().to_str().context("unsupported non-UTF8 workspace path")?;
            parts.push(s);
        }
        let joined = parts.join("/");
        ensure!(valid_path(&joined) && !reserved_index(&joined), "invalid or reserved workspace path");
        let kind = if meta.is_dir() { Kind::Directory } else { Kind::File };
        return Ok((joined, Some((kind, true))));
    }
    let normalized = trimmed.replace('\\', "/");
    let normalized = normalized.trim_matches('/');
    if normalized.is_empty() {
        return Ok((String::new(), Some((Kind::Directory, true))));
    }
    ensure!(valid_path(normalized) && !reserved_index(normalized), "invalid or reserved relative path");
    let full = normalized.split('/').fold(workspace_root.to_path_buf(), |acc, p| acc.join(p));
    let observed = match fs::symlink_metadata(&full) {
        Ok(meta) => {
            ensure!(!meta.file_type().is_symlink(), "reparse point or symlink target is not permitted");
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(meta.file_attributes() & 0x400 == 0, "reparse point target is not permitted");
            }
            let root_canon = workspace_root.canonicalize().context("workspace root unavailable")?;
            let full_canon = full.canonicalize().context("target canonicalize failed")?;
            ensure!(full_canon.starts_with(&root_canon), "target path escaped workspace root");
            Some((if meta.is_dir() { Kind::Directory } else { Kind::File }, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    Ok((normalized.to_owned(), observed))
}

fn build_snapshot_json(
    surface: &str,
    execution_scope: &str,
    activated: bool,
    key_ready: bool,
    policy: &Policy,
    policy_digest: &str,
    control_generation: u64,
    split: &LargeFileSplitPolicyV2,
    catalog_generation: u64,
    workspace_root: &Path,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let def = policy.default_effective();
    let (def_split_mode, def_thresh, def_part) = split_fields(split.default_setting());

    // Merge V1 and V2 rules by normalized lowercase path while verifying kind consistency.
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut v1_map: BTreeMap<String, &Rule> = BTreeMap::new();
    let mut v2_map: BTreeMap<String, &SplitRuleV2> = BTreeMap::new();
    for r in policy.rules() {
        keys.insert(r.path.clone());
        v1_map.insert(r.path.clone(), r);
    }
    for r in split.rules() {
        keys.insert(r.path.clone());
        v2_map.insert(r.path.clone(), r);
    }
    let mut ordered_keys: Vec<String> = keys.into_iter().collect();
    ordered_keys.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    let mut rules_json = Vec::with_capacity(ordered_keys.len());
    for k in ordered_keys {
        let r1 = v1_map.get(&k).copied();
        let r2 = v2_map.get(&k).copied();
        let kind = r1.map(|r| r.kind).or_else(|| r2.map(|r| r.kind)).unwrap_or(Kind::Directory);
        let comp_str = match r1.and_then(|r| r.patch.compress) {
            None => "inherit",
            Some(c) => compression_str(c),
        };
        let crypt_str = TriBoolChoice::from_option(r1.and_then(|r| r.patch.content_crypt));
        let preview_str_choice = TriBoolChoice::from_option(r1.and_then(|r| r.patch.self_preview));
        let (sp_mode, sp_thresh, sp_part) = match r2.map(|r| r.setting) {
            None => ("inherit", DEFAULT_SPLIT_THRESHOLD_BYTES, DEFAULT_SPLIT_PART_BYTES),
            Some(s) => split_fields(s),
        };
        rules_json.push(serde_json::json!({
            "kind": match kind { Kind::Directory => "directory", Kind::File => "file" },
            "path": k,
            "compression": comp_str,
            "content_crypt": crypt_str,
            "pack": TriBoolChoice::from_option(r1.and_then(|r| r.patch.pack)),
            "self_preview": preview_str_choice,
            "split_mode": sp_mode,
            "split_threshold_bytes": sp_thresh,
            "split_part_bytes": sp_part,
        }));
    }

    let target_json = if let Some(raw_target) = target.filter(|s| !s.trim().is_empty()) {
        let (rel, observed) = canonical_relative_rule_path(workspace_root, raw_target)?;
        if rel.is_empty() {
            let preview_route = split.default_setting().preview_route(def, key_ready)?;
            serde_json::json!({
                "requested": raw_target,
                "relative_path": "",
                "is_root": true,
                "kind": "directory",
                "exists_locally": true,
                "effective": {
                    "compression": compression_str(def.compress),
                    "content_crypt": def.content_crypt,
                    "pack": def.pack,
                    "self_preview": def.self_preview,
                    "preview_route": preview_str(preview_route),
                    "split_mode": def_split_mode,
                    "split_threshold_bytes": def_thresh,
                    "split_part_bytes": def_part,
                }
            })
        } else {
            let folded = rel.to_lowercase();
            let rule_kind = v1_map
                .get(&folded)
                .map(|r| r.kind)
                .or_else(|| v2_map.get(&folded).map(|r| r.kind));
            let (kind, exists_locally) = match (observed, rule_kind) {
                (Some((obs_kind, _)), _) => (obs_kind, true),
                (None, Some(rk)) => (rk, false),
                (None, None) => (Kind::Directory, false),
            };
            let eff = policy
                .resolve(policy.binding(), &rel, true, key_ready)
                .map_err(|e| anyhow::anyhow!("resolve processor policy for {rel}: {e}"))?;
            let eff_split = split.resolve(split.binding(), &rel)?;
            let preview_route = eff_split.preview_route(eff, key_ready)?;
            let (sp_mode, sp_thresh, sp_part) = split_fields(eff_split);
            serde_json::json!({
                "requested": raw_target,
                "relative_path": folded,
                "is_root": false,
                "kind": match kind { Kind::Directory => "directory", Kind::File => "file" },
                "exists_locally": exists_locally,
                "effective": {
                    "compression": compression_str(eff.compress),
                    "content_crypt": eff.content_crypt,
                    "pack": eff.pack,
                    "self_preview": eff.self_preview,
                    "preview_route": preview_str(preview_route),
                    "split_mode": sp_mode,
                    "split_threshold_bytes": sp_thresh,
                    "split_part_bytes": sp_part,
                }
            })
        }
    } else {
        serde_json::Value::Null
    };

    Ok(serde_json::json!({
        "schema": 1,
        "surface": surface,
        "execution_scope": execution_scope,
        "configuration_saved": activated,
        "activated": execution_scope == "managed_local_sync_and_put" && control_generation > 0,
        // The V2 split settings are durable configuration/preview only. The
        // managed writer currently freezes compression/crypt, not split V2.
        "processor_write_active": execution_scope == "managed_local_sync_and_put" && control_generation > 0,
        "split_configured": !matches!(split.default_setting(),SplitSettingV2::Off) ||
            split.rules().iter().any(|r| !matches!(r.setting,SplitSettingV2::Off)),
        "split_execution_active": false,
        "split_execution_scope": "configuration_only",
        // Ordinary preview allows evaluation of desired encrypted rules, but
        // no live transform key/consumer has been qualified by this reader.
        "key_ready": execution_scope == "managed_local_sync_and_put" && key_ready,
        "preview_key_assumed": execution_scope != "managed_local_sync_and_put",
        "policy_revision": policy.revision(),
        "policy_digest": policy_digest,
        "control_generation": control_generation,
        "split_revision": split.revision(),
        "catalog_generation": catalog_generation,
        "workspace_root": workspace_root,
        "default": {
            "compression": compression_str(def.compress),
            "content_crypt": def.content_crypt,
            "pack": def.pack,
            "self_preview": def.self_preview,
            "split_mode": def_split_mode,
            "split_threshold_bytes": def_thresh,
            "split_part_bytes": def_part,
        },
        "rules": rules_json,
        "target": target_json,
    }))
}

fn upsert_rules(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    workspace_root: &Path,
    edit: &ProcessorRuleEditInput,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    upsert_rules_with_pack(binding, current_v1, current_v2, workspace_root, edit, TriBoolChoice::Inherit)
}

// Additive draft preparation for a future explicitly enrolled processor owner.
// A returned Policy is not a durable activation, key grant or permission to
// publish bytes. The legacy public edit inputs and writer remain unchanged.
pub(crate) fn upsert_rules_with_pack(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    workspace_root: &Path,
    edit: &ProcessorRuleEditInput,
    pack: TriBoolChoice,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    ensure!(current_v1.binding() == binding && current_v2.binding() == binding, "processor policy binding conflict");
    ensure!(current_v1.revision() == edit.expected_revision, "processor policy revision conflict");
    ensure!(current_v2.revision() == edit.expected_split_revision, "split policy revision conflict");
    let (rel, observed) = canonical_relative_rule_path(workspace_root, &edit.path)?;
    ensure!(!rel.is_empty(), "use set-default to modify workspace root defaults");
    if let Some((actual_kind, true)) = observed {
        ensure!(actual_kind == edit.kind, "selected path kind differs from on-disk item kind");
    }
    let folded = rel.to_lowercase();

    let mut next_v1_rules: Vec<Rule> = current_v1
        .rules()
        .iter()
        .filter(|r| r.path != folded)
        .cloned()
        .collect();
    let patch = Patch {
        content_crypt: edit.content_crypt.into_option(),
        name: None,
        compress: edit.compression.into_option(),
        pack: pack.into_option(),
        self_preview: edit.self_preview.into_option(),
    };
    if patch.content_crypt.is_some() || patch.compress.is_some() || patch.pack.is_some() || patch.self_preview.is_some() {
        next_v1_rules.push(Rule { kind: edit.kind, path: folded.clone(), patch });
    }
    let next_v1 = Policy::new(binding.clone(), current_v1.default_effective(), next_v1_rules)
        .map_err(|e| anyhow::anyhow!("invalid processor policy rule: {e}"))?;

    let mut next_v2_rules: Vec<SplitRuleV2> = current_v2
        .rules()
        .iter()
        .filter(|r| r.path != folded)
        .cloned()
        .collect();
    if let SplitChoice::Set(setting) = edit.split {
        next_v2_rules.push(SplitRuleV2 { kind: edit.kind, path: folded, setting });
    }
    let next_v2_rev = if current_v2.rules() == next_v2_rules.as_slice() {
        current_v2.revision()
    } else {
        current_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(
        binding.clone(),
        next_v2_rev,
        current_v2.default_setting(),
        next_v2_rules,
    )?;
    Ok((next_v1, next_v2))
}

// Same draft-only contract as the rule helper. The owner's durable compare-
// and-commit must assign the next processor revision and bind both policy
// digests; do not write either ordinary preview file independently.
pub(crate) fn default_rules_with_pack(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    input: &ProcessorDefaultEditInput,
    pack: bool,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    ensure!(current_v1.binding() == binding && current_v2.binding() == binding, "processor policy binding conflict");
    ensure!(current_v1.revision() == input.expected_revision, "processor policy revision conflict");
    ensure!(current_v2.revision() == input.expected_split_revision, "split policy revision conflict");
    let next_v1 = Policy::new(binding.clone(), Effective {
        content_crypt: input.content_crypt, name: NameMode::Plain,
        compress: input.compression, pack, self_preview: input.self_preview,
    }, current_v1.rules().to_vec()).map_err(|e| anyhow::anyhow!("invalid default processor policy: {e}"))?;
    let split_revision = if current_v2.default_setting() == input.split {
        current_v2.revision()
    } else {
        current_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(binding.clone(), split_revision, input.split, current_v2.rules().to_vec())?;
    Ok((next_v1, next_v2))
}

fn remove_rule_pair(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    workspace_root: &Path,
    expected_revision: u64,
    expected_split_revision: u64,
    kind: Kind,
    raw_path: &str,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    ensure!(current_v1.revision() == expected_revision, "processor policy revision conflict");
    ensure!(current_v2.revision() == expected_split_revision, "split policy revision conflict");
    let (rel, _) = canonical_relative_rule_path(workspace_root, raw_path)?;
    ensure!(!rel.is_empty(), "cannot remove workspace root default");
    let folded = rel.to_lowercase();
    for existing in current_v1.rules() {
        if existing.path == folded {
            ensure!(existing.kind == kind, "rule kind mismatch on remove");
        }
    }
    for existing in current_v2.rules() {
        if existing.path == folded {
            ensure!(existing.kind == kind, "split rule kind mismatch on remove");
        }
    }
    let next_v1_rules: Vec<Rule> = current_v1.rules().iter().filter(|r| r.path != folded).cloned().collect();
    let next_v1 = Policy::new(binding.clone(), current_v1.default_effective(), next_v1_rules)
        .map_err(|e| anyhow::anyhow!("invalid processor policy after rule removal: {e}"))?;
    let next_v2_rules: Vec<SplitRuleV2> = current_v2.rules().iter().filter(|r| r.path != folded).cloned().collect();
    let next_v2_rev = if current_v2.rules() == next_v2_rules.as_slice() {
        current_v2.revision()
    } else {
        current_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(binding.clone(), next_v2_rev, current_v2.default_setting(), next_v2_rules)?;
    Ok((next_v1, next_v2))
}

struct ActiveSessionGrant<'a> {
    session: &'a ManagedSession,
    pointer: ProcessorActivationPointer,
    dir: PathBuf,
    physical: String,
    lease: crate::large_file_chunk_local::RootLease,
}
impl<'a> ActiveSessionGrant<'a> {
    fn new(session: &'a ManagedSession, pointer: ProcessorActivationPointer) -> Result<Self> {
        let named = session.control_dir();
        security::private_dir(&named)?;
        let physical = security::identity(&named, true)?;
        let dir = named.canonicalize()?;
        ensure!(security::identity(&dir,true)? == physical, "processor control physical identity changed");
        let lease = crate::large_file_chunk_local::RootLease::open(&dir)?;
        let grant = Self { session,pointer,dir,physical,lease };
        grant.requalify()?; Ok(grant)
    }
    fn requalify(&self) -> Result<()> {
        self.lease.verify()?;
        let (state,profile)=existing_profile(&self.session.state)?;
        ensure!(state==self.session.state && profile==self.session.profile,
            "managed processor profile/owner changed");
        let named=self.session.control_dir();
        security::private_dir(&named)?;
        ensure!(named.canonicalize()?==self.dir && security::identity(&named,true)?==self.physical &&
            security::identity(&self.dir,true)?==self.physical,"processor control identity changed");
        let (scope,epoch)=self.session.owner_scope_and_epoch()?;
        ensure!(opaque(&scope) && opaque(&epoch) && self.pointer.owner_scope()==scope &&
            self.pointer.owner_epoch()==epoch && self.pointer.binding()==&profile.public.binding &&
            self.pointer.repo_id()==profile.public.repo_id && self.pointer.control_generation()>0 &&
            self.session.authority.catalog(&profile.public.binding),"processor control current owner mismatch");
        Ok(())
    }
}
impl ProcessorControlGrant for ActiveSessionGrant<'_> {
    fn current_floor(&self) -> Option<ProcessorActivationPointer> {
        self.requalify().ok()?; Some(self.pointer.clone())
    }
    fn permits_control(&self, dir: &Path, physical: &str, expected: &ProcessorActivationPointer) -> bool {
        dir == self.dir && physical == self.physical && expected == &self.pointer && self.requalify().is_ok()
    }
}

impl ManagedSession {
    fn legacy_default_effective(&self) -> Effective {
        let p = &self.profile.public;
        let compress = match p.compression {
            Compression::Raw => PCompression::Off,
            Compression::Gzip => PCompression::Gzip,
            Compression::Zstd => PCompression::Zstd,
        };
        Effective { content_crypt: p.content_crypt, compress, ..Effective::default() }
    }

    fn policy_dir(&self) -> PathBuf {
        self.state.join("processor-policy")
    }
    fn control_dir(&self) -> PathBuf {
        self.state.join("processor-control")
    }
    fn split_dir(&self) -> PathBuf {
        self.state.join("processor-split-v2")
    }

    fn owner_scope_and_epoch(&self) -> Result<(String, String)> {
        let p = &self.profile;
        let scope_bytes = serde_json::to_vec(&(
            "CloudSync/managed-processor-owner-scope-v1",
            &p.public.repo_id,
            &p.workspace_id,
            &p.state_id,
            &p.repository_id,
        ))?;
        let epoch_bytes = serde_json::to_vec(&(
            "CloudSync/managed-processor-owner-epoch-v1",
            &p.public.repo_id,
            &p.state_id,
            p.public.parameters.key_version,
        ))?;
        Ok((
            blake3::hash(&scope_bytes).to_hex().to_string(),
            blake3::hash(&epoch_bytes).to_hex().to_string(),
        ))
    }

    fn load_managed_policy_state(&self) -> Result<(Policy, Option<ProcessorActivationPointer>, LargeFileSplitPolicyV2)> {
        let binding = &self.profile.public.binding;
        let legacy = self.legacy_default_effective();
        let policy_dir = self.policy_dir();
        let control_dir = self.control_dir();
        let split_dir = self.split_dir();

        let policy = match fs::symlink_metadata(&policy_dir) {
            Ok(_) => {
                security::private_dir(&policy_dir)?;
                LocalProcessorPolicyStore::open(policy_dir, binding.clone(), legacy)
                    .map_err(|e| anyhow::anyhow!("open managed processor policy store: {e}"))?
                    .load()
                    .map_err(|e| anyhow::anyhow!("load managed processor policy: {e}"))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Policy::new(binding.clone(), legacy, vec![]).map_err(|e| anyhow::anyhow!("init default policy: {e}"))?
            }
            Err(e) => return Err(e.into()),
        };

        let pointer = match fs::symlink_metadata(&control_dir) {
            Ok(_) => {
                security::private_dir(&control_dir)?;
                let n = latest_control_generation(&control_dir)?;
                if n == 0 {
                    None
                } else {
                    let wire = read_control_generation(&control_dir, n)?;
                    let p: ProcessorActivationPointer =
                        self.keys.catalog.open("processor-activation-v1", &n.to_string(), &wire)?;
                    let (expected_scope, expected_epoch) = self.owner_scope_and_epoch()?;
                    let body = serde_json::to_vec(&policy)?;
                    let digest = ManagedWriteRecipe::policy_digest(&policy)
                        .map_err(|e| anyhow::anyhow!("policy digest failed: {e}"))?;
                    ensure!(
                        p.control_generation() == n
                            && p.binding() == binding
                            && p.repo_id() == self.profile.public.repo_id
                            && p.owner_scope() == expected_scope
                            && p.owner_epoch() == expected_epoch
                            && p.policy_revision() == policy.revision()
                            && p.policy_revision() > 0
                            && p.policy_digest() == digest
                            && p.policy_bytes() == body.len() as u64,
                        "durable processor activation pointer mismatch"
                    );
                    Some(p)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if policy.revision() > 0 {
            ensure!(pointer.is_some(), "persisted processor policy lacks sealed activation pointer");
        }

        let split = match fs::symlink_metadata(&split_dir) {
            Ok(_) => {
                security::private_dir(&split_dir)?;
                let n = latest_control_generation(&split_dir)?;
                if n == 0 {
                    LargeFileSplitPolicyV2::off(binding.clone())
                } else {
                    let wire = read_control_generation(&split_dir, n)?;
                    let sp: LargeFileSplitPolicyV2 =
                        self.keys.catalog.open("processor-split-v2", &n.to_string(), &wire)?;
                    ensure!(sp.binding() == binding && sp.revision() == n, "durable split policy mismatch");
                    sp
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => LargeFileSplitPolicyV2::off(binding.clone()),
            Err(e) => return Err(e.into()),
        };

        Ok((policy, pointer, split))
    }

    // Read-only fail-closed admission before any managed sync/index or catalog
    // mutation. An interrupted policy pair cannot be treated as legacy Off.
    // A common durable writer transaction/lease is a separate follow-on.
    pub(crate) fn ensure_processor_pair_ready(&self) -> Result<()> {
        self.load_managed_policy_state().map(|_| ())
    }

    // The existing selected-fresh route freezes a legacy recipe. It must
    // not be used with an active per-path processor pointer or incomplete
    // policy pair until a separately qualified selected-rule route exists.
    pub(super) fn ensure_selected_processor_legacy(&self) -> Result<()> {
        let (policy,pointer,_) = self.load_managed_policy_state()?;
        ensure!(policy.revision()==0 && pointer.is_none(),
            "selected fresh transfer with active processor policy is not qualified; no selected transfer attempted");
        Ok(())
    }

    pub(crate) fn active_write_recipe(&self, path: &str, id: &str) -> Result<(ManagedWriteRecipe, Option<u64>)> {
        let p = &self.profile.public;
        ensure!(self.authority.scope(&p.binding, id, path), "managed recipe authority");
        let (policy, pointer, _) = self.load_managed_policy_state()?;
        let Some(pointer) = pointer else {
            return Ok((self.legacy_write_recipe(path, id)?, None));
        };
        let recipe = ManagedWriteRecipe::freeze(
            &policy,
            &p.binding,
            path,
            true,
            self.keys.read_content().is_some(),
            p.parameters.key_version,
            pointer.policy_revision(),
            pointer.policy_digest(),
        )
        .map_err(|e| anyhow::anyhow!("freeze active managed write recipe: {e}"))?;
        Ok((recipe, Some(pointer.policy_revision())))
    }

    pub(crate) fn refresh_active_processor_pointer(&self) -> Result<()> {
        let (policy, pointer, _) = self.load_managed_policy_state()?;
        let Some(pointer) = pointer else {
            return Ok(());
        };
        let p = &self.profile;
        let object = LocalManagedRepository::open(&p.repository, p.public.binding.clone(), &p.public.repo_id, &self.authority)?;
        let g = object.catalog_latest(&self.keys.catalog)?;
        let current = object.read_catalog(g, &self.keys.catalog)?;
        let cat_digest = catalog_canonical_digest(&current)?;
        if pointer.catalog_generation() == g && pointer.catalog_digest() == cat_digest {
            return Ok(());
        }
        let control_dir = self.control_dir().canonicalize()?;
        let control_id = security::identity(&control_dir, true)?;
        let expected_ctrl = pointer.control_generation();
        let next_ctrl = expected_ctrl.checked_add(1).context("control generation overflow")?;
        let next_ptr = ProcessorActivationPointer::new(
            p.public.binding.clone(),
            p.public.repo_id.clone(),
            pointer.owner_scope().to_owned(),
            pointer.owner_epoch().to_owned(),
            next_ctrl,
            g,
            cat_digest,
            pointer.policy_revision(),
            pointer.policy_digest().to_owned(),
            pointer.policy_bytes(),
        );
        let sealed = self.keys.catalog.seal("processor-activation-v1", &next_ctrl.to_string(), &next_ptr)?;
        publish_control_generation(&control_dir, expected_ctrl, &sealed, || {
            security::private_dir(&control_dir)?;
            ensure!(security::identity(&control_dir, true)? == control_id, "processor control directory changed");
            Ok(())
        })?;
        crate::cloud::write_verified_explorer_processor_policy(
            &self.state,
            p.public.binding.clone(),
            policy.revision(),
            policy.default_effective(),
            policy.rules().to_vec(),
            next_ctrl,
            self.keys.read_content().is_some(),
        )?;
        Ok(())
    }

    /// Observe per-item verified processor glyphs through `ProcessorControlReader` when active.
    pub fn current_item_processor_glyphs(&self, path: &str) -> Result<Option<Vec<(u8, u16)>>> {
        let (_, pointer, _) = self.load_managed_policy_state()?;
        let Some(pointer) = pointer else {
            return Ok(None);
        };
        let p = &self.profile;
        let object = LocalManagedRepository::open(&p.repository, p.public.binding.clone(), &p.public.repo_id, &self.authority)?;
        let g = object.catalog_latest(&self.keys.catalog)?;
        let current = object.read_catalog(g, &self.keys.catalog)?;
        let Some(file) = current.file_by_path(path) else {
            return Ok(None);
        };
        let policy_store = LocalProcessorPolicyStore::open(
            self.policy_dir(),
            p.public.binding.clone(),
            self.legacy_default_effective(),
        )
        .map_err(|e| anyhow::anyhow!("open policy store: {e}"))?;
        let grant = ActiveSessionGrant::new(self,pointer)?;
        let reader = ProcessorControlReader::open(grant.dir.clone(), &self.keys.catalog, &policy_store, &grant)?;
        Ok(object
            .current_processor_glyphs(
                &file.id,
                &file.path,
                &self.keys.manifest,
                &self.keys.catalog,
                &reader,
                self.keys.read_content().is_some(),
            )
            .map(|v| v.into_iter().map(|gl| (gl.property_id, gl.resource_id)).collect()))
    }

    fn ensure_private_control_dirs(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        for dir in [self.policy_dir(), self.control_dir(), self.split_dir()] {
            match fs::symlink_metadata(&dir) {
                Ok(_) => security::private_dir(&dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => security::create_private(&dir)?,
                Err(e) => return Err(e.into()),
            }
        }
        Ok((
            self.policy_dir().canonicalize()?,
            self.control_dir().canonicalize()?,
            self.split_dir().canonicalize()?,
        ))
    }

    fn commit_managed_policy_pair(
        &self,
        expected_revision: u64,
        next_v1: Policy,
        expected_split_revision: u64,
        next_v2: LargeFileSplitPolicyV2,
        target: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (state, current_profile) = existing_profile(&self.state)?;
        ensure!(state == self.state && current_profile == self.profile, "managed profile changed; reopen session");
        let p = &self.profile;
        let object = LocalManagedRepository::open(&p.repository, p.public.binding.clone(), &p.public.repo_id, &self.authority)?;
        let g = object.catalog_latest(&self.keys.catalog)?;
        ensure!(g > 0, "repository has no authenticated genesis");
        let catalog = object.read_catalog(g, &self.keys.catalog)?;
        let cat_digest = catalog_canonical_digest(&catalog)?;

        let (cur_v1, cur_ptr, cur_v2) = self.load_managed_policy_state()?;
        ensure!(cur_v1.revision() == expected_revision, "processor policy revision conflict");
        ensure!(cur_v2.revision() == expected_split_revision, "split policy revision conflict");

        let (policy_dir, control_dir, split_dir) = self.ensure_private_control_dirs()?;
        let store = LocalProcessorPolicyStore::open(policy_dir, p.public.binding.clone(), self.legacy_default_effective())
            .map_err(|e| anyhow::anyhow!("open policy store: {e}"))?;
        let key_ready = self.keys.read_content().is_some();
        let saved_v1 = store
            .apply(expected_revision, Some(next_v1), key_ready)
            .map_err(|e| anyhow::anyhow!("apply processor policy: {e}"))?
            .context("processor policy apply cancelled")?;

        let saved_v2 = if next_v2.revision() > expected_split_revision {
            let split_id = security::identity(&split_dir, true)?;
            let sealed_split = self.keys.catalog.seal("processor-split-v2", &next_v2.revision().to_string(), &next_v2)?;
            publish_control_generation(&split_dir, expected_split_revision, &sealed_split, || {
                security::private_dir(&split_dir)?;
                ensure!(security::identity(&split_dir, true)? == split_id, "split policy directory changed");
                Ok(())
            })?;
            next_v2
        } else {
            cur_v2
        };

        let policy_digest = ManagedWriteRecipe::policy_digest(&saved_v1)
            .map_err(|e| anyhow::anyhow!("compute policy digest: {e}"))?;
        let control_gen = if saved_v1.revision() > 0 {
            let expected_ctrl = cur_ptr.as_ref().map_or(0, ProcessorActivationPointer::control_generation);
            let need_publish = cur_ptr.as_ref().is_none_or(|ptr| {
                ptr.policy_revision() != saved_v1.revision()
                    || ptr.policy_digest() != policy_digest
                    || ptr.catalog_generation() != g
                    || ptr.catalog_digest() != cat_digest
            });
            if need_publish {
                let (owner_scope, owner_epoch) = self.owner_scope_and_epoch()?;
                let next_ctrl = expected_ctrl.checked_add(1).context("control generation overflow")?;
                let body = serde_json::to_vec(&saved_v1)?;
                let pointer = ProcessorActivationPointer::new(
                    p.public.binding.clone(),
                    p.public.repo_id.clone(),
                    owner_scope,
                    owner_epoch,
                    next_ctrl,
                    g,
                    cat_digest,
                    saved_v1.revision(),
                    policy_digest.clone(),
                    body.len() as u64,
                );
                let control_id = security::identity(&control_dir, true)?;
                let sealed = self.keys.catalog.seal("processor-activation-v1", &next_ctrl.to_string(), &pointer)?;
                publish_control_generation(&control_dir, expected_ctrl, &sealed, || {
                    security::private_dir(&control_dir)?;
                    ensure!(security::identity(&control_dir, true)? == control_id, "processor control directory changed");
                    Ok(())
                })?;
                crate::cloud::write_verified_explorer_processor_policy(
                    &self.state,
                    p.public.binding.clone(),
                    saved_v1.revision(),
                    saved_v1.default_effective(),
                    saved_v1.rules().to_vec(),
                    next_ctrl,
                    key_ready,
                )?;
                next_ctrl
            } else {
                expected_ctrl
            }
        } else {
            0
        };

        build_snapshot_json(
            "managed_local",
            "managed_local_sync_and_put",
            control_gen > 0 || saved_v2.revision() > 0,
            key_ready,
            &saved_v1,
            &policy_digest,
            control_gen,
            &saved_v2,
            g,
            &p.workspace,
            target,
        )
    }

    pub fn processor_policy_get(&self, target: Option<&str>) -> Result<serde_json::Value> {
        let (state, current_profile) = existing_profile(&self.state)?;
        ensure!(state == self.state && current_profile == self.profile, "managed profile changed; reopen session");
        let p = &self.profile;
        let object = LocalManagedRepository::open(&p.repository, p.public.binding.clone(), &p.public.repo_id, &self.authority)?;
        let g = object.catalog_latest(&self.keys.catalog)?;
        object.read_catalog(g, &self.keys.catalog)?;
        let (policy, pointer, split) = self.load_managed_policy_state()?;
        let digest = ManagedWriteRecipe::policy_digest(&policy)
            .map_err(|e| anyhow::anyhow!("compute policy digest: {e}"))?;
        let ctrl_gen = pointer.as_ref().map_or(0, ProcessorActivationPointer::control_generation);
        build_snapshot_json(
            "managed_local",
            "managed_local_sync_and_put",
            pointer.is_some() || split.revision() > 0,
            self.keys.read_content().is_some(),
            &policy,
            &digest,
            ctrl_gen,
            &split,
            g,
            &p.workspace,
            target,
        )
    }

    pub fn processor_policy_set_rule(&self, edit: ProcessorRuleEditInput, target: Option<&str>) -> Result<serde_json::Value> {
        let (cur_v1, _, cur_v2) = self.load_managed_policy_state()?;
        let (next_v1, next_v2) = upsert_rules(&self.profile.public.binding, &cur_v1, &cur_v2, &self.profile.workspace, &edit)?;
        self.commit_managed_policy_pair(edit.expected_revision, next_v1, edit.expected_split_revision, next_v2, target)
    }

    pub fn processor_policy_remove_rule(
        &self,
        expected_revision: u64,
        expected_split_revision: u64,
        kind: Kind,
        path: &str,
        target: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (cur_v1, _, cur_v2) = self.load_managed_policy_state()?;
        let (next_v1, next_v2) = remove_rule_pair(
            &self.profile.public.binding,
            &cur_v1,
            &cur_v2,
            &self.profile.workspace,
            expected_revision,
            expected_split_revision,
            kind,
            path,
        )?;
        self.commit_managed_policy_pair(expected_revision, next_v1, expected_split_revision, next_v2, target)
    }

    pub fn processor_policy_set_default(&self, input: ProcessorDefaultEditInput, target: Option<&str>) -> Result<serde_json::Value> {
        let (cur_v1, _, cur_v2) = self.load_managed_policy_state()?;
        ensure!(cur_v1.revision() == input.expected_revision, "processor policy revision conflict");
        ensure!(cur_v2.revision() == input.expected_split_revision, "split policy revision conflict");
        let next_def = Effective {
            content_crypt: input.content_crypt,
            name: NameMode::Plain,
            compress: input.compression,
            pack: false,
            self_preview: input.self_preview,
        };
        let next_v1 = Policy::new(self.profile.public.binding.clone(), next_def, cur_v1.rules().to_vec())
            .map_err(|e| anyhow::anyhow!("invalid default processor policy: {e}"))?;
        let next_v2_rev = if cur_v2.default_setting() == input.split {
            cur_v2.revision()
        } else {
            cur_v2.revision().checked_add(1).context("split revision overflow")?
        };
        let next_v2 = LargeFileSplitPolicyV2::new(
            self.profile.public.binding.clone(),
            next_v2_rev,
            input.split,
            cur_v2.rules().to_vec(),
        )?;
        self.commit_managed_policy_pair(input.expected_revision, next_v1, input.expected_split_revision, next_v2, target)
    }
}

// ---- Ordinary desktop workspace Explorer processor policy controller ----

fn load_workspace_explorer_state(
    workspace_root: &Path,
    state_dir: &Path,
) -> Result<(Binding, Policy, u64, LargeFileSplitPolicyV2)> {
    let root_canon = security::existing_dir(workspace_root)?;
    let state_canon = security::existing_dir(state_dir)?;
    ensure!(disjoint(&root_canon, &state_canon), "workspace and state must be disjoint");
    let root_id = blake3::hash(security::identity(&root_canon, true)?.as_bytes()).to_hex().to_string();
    let state_id = blake3::hash(security::identity(&state_canon, true)?.as_bytes()).to_hex().to_string();
    let default_binding = Binding::new("cloudsync-workspace", &state_id, &root_id)
        .map_err(|_| anyhow::anyhow!("invalid workspace policy binding"))?;

    let (binding, policy, ctrl_gen) = match crate::cloud::load_verified_explorer_processor_policy(&state_canon)? {
        Some(cfg) => (cfg.policy.binding().clone(), cfg.policy, cfg.control_generation),
        None => {
            let p = Policy::new(default_binding.clone(), Effective::default(), vec![])
                .map_err(|e| anyhow::anyhow!("init explorer policy: {e}"))?;
            (default_binding, p, 0)
        }
    };

    let split_path = state_canon.join(EXPLORER_SPLIT_POLICY_FILE);
    let split = match fs::read(&split_path) {
        Ok(bytes) => {
            ensure!(bytes.len() <= 1024 * 1024, "explorer split policy too large");
            let sp: LargeFileSplitPolicyV2 = serde_json::from_slice(&bytes).context("parse explorer-split-policy-v2.json")?;
            ensure!(sp.binding() == &binding, "explorer split policy binding mismatch");
            sp
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LargeFileSplitPolicyV2::off(binding.clone()),
        Err(e) => return Err(e.into()),
    };

    Ok((binding, policy, ctrl_gen, split))
}

fn save_workspace_explorer_state(
    _workspace_root: &Path,
    _state_dir: &Path,
    _expected_revision: u64,
    _next_v1: Policy,
    _expected_split_revision: u64,
    _next_v2: LargeFileSplitPolicyV2,
    _target: Option<&str>,
) -> Result<serde_json::Value> {
    // Existing WPS storage Config transform_rules are consumed separately
    // under its transform fingerprint. This ordinary editor does not own
    // a storage Config or the unique durable pair activation authority.
    // Do not publish desired UI policy as actual, write either policy file,
    // or signal sync. Existing preview/readback stays available unchanged.
    anyhow::bail!("ordinary processor policy is configuration-preview only; use an explicitly bound storage configuration; no changes saved")
}

pub fn workspace_explorer_policy_get(workspace_root: &Path, state_dir: &Path, target: Option<&str>) -> Result<serde_json::Value> {
    let root_canon = security::existing_dir(workspace_root)?;
    let state_canon = security::existing_dir(state_dir)?;
    let (_, policy, ctrl_gen, split) = load_workspace_explorer_state(&root_canon, &state_canon)?;
    let digest = ManagedWriteRecipe::policy_digest(&policy)
        .map_err(|e| anyhow::anyhow!("compute policy digest: {e}"))?;
    build_snapshot_json(
        "workspace_explorer",
        "ordinary_configuration_preview_only",
        ctrl_gen > 0 || split.revision() > 0,
        true,
        &policy,
        &digest,
        ctrl_gen,
        &split,
        0,
        &root_canon,
        target,
    )
}

pub fn workspace_explorer_policy_set_rule(
    workspace_root: &Path,
    state_dir: &Path,
    edit: ProcessorRuleEditInput,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let root_canon = security::existing_dir(workspace_root)?;
    let (binding, cur_v1, _, cur_v2) = load_workspace_explorer_state(&root_canon, state_dir)?;
    let (next_v1, next_v2) = upsert_rules(&binding, &cur_v1, &cur_v2, &root_canon, &edit)?;
    save_workspace_explorer_state(&root_canon, state_dir, edit.expected_revision, next_v1, edit.expected_split_revision, next_v2, target)
}

pub fn workspace_explorer_policy_remove_rule(
    workspace_root: &Path,
    state_dir: &Path,
    expected_revision: u64,
    expected_split_revision: u64,
    kind: Kind,
    path: &str,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let root_canon = security::existing_dir(workspace_root)?;
    let (binding, cur_v1, _, cur_v2) = load_workspace_explorer_state(&root_canon, state_dir)?;
    let (next_v1, next_v2) = remove_rule_pair(&binding, &cur_v1, &cur_v2, &root_canon, expected_revision, expected_split_revision, kind, path)?;
    save_workspace_explorer_state(&root_canon, state_dir, expected_revision, next_v1, expected_split_revision, next_v2, target)
}

pub fn workspace_explorer_policy_set_default(
    workspace_root: &Path,
    state_dir: &Path,
    input: ProcessorDefaultEditInput,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let root_canon = security::existing_dir(workspace_root)?;
    let (binding, cur_v1, _, cur_v2) = load_workspace_explorer_state(&root_canon, state_dir)?;
    ensure!(cur_v1.revision() == input.expected_revision, "processor policy revision conflict");
    ensure!(cur_v2.revision() == input.expected_split_revision, "split policy revision conflict");
    let next_def = Effective {
        content_crypt: input.content_crypt,
        name: NameMode::Plain,
        compress: input.compression,
        pack: false,
        self_preview: input.self_preview,
    };
    let next_v1 = Policy::new(binding.clone(), next_def, cur_v1.rules().to_vec())
        .map_err(|e| anyhow::anyhow!("invalid default processor policy: {e}"))?;
    let next_v2_rev = if cur_v2.default_setting() == input.split {
        cur_v2.revision()
    } else {
        cur_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(binding, next_v2_rev, input.split, cur_v2.rules().to_vec())?;
    save_workspace_explorer_state(&root_canon, state_dir, input.expected_revision, next_v1, input.expected_split_revision, next_v2, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_in_pack_policy_drafts_preserve_rules_and_do_not_activate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("Docs"))?;
        fs::write(root.join("Docs/a.bin"), b"owned synthetic")?;
        let binding = Binding::new("native", "pack-draft", "owned").unwrap();
        let policy = Policy::new(binding.clone(), Effective::default(), vec![]).unwrap();
        let split = LargeFileSplitPolicyV2::off(binding.clone());
        let mut edit = ProcessorRuleEditInput {
            expected_revision: 0, expected_split_revision: 0, kind: Kind::Directory,
            path: "Docs".into(), compression: CompressionChoice::Inherit,
            content_crypt: TriBoolChoice::Inherit, self_preview: TriBoolChoice::Inherit,
            split: SplitChoice::Inherit,
        };
        let (on, split) = upsert_rules_with_pack(&binding, &policy, &split, &root, &edit, TriBoolChoice::On)?;
        assert!(on.resolve(&binding, "Docs/a.bin", true, true).unwrap().pack);
        assert!(!on.resolve(&binding, "Other/a.bin", true, true).unwrap().pack);
        let digest = ManagedWriteRecipe::policy_digest(&on).unwrap();
        assert!(ManagedWriteRecipe::freeze(&on, &binding, "Docs/a.bin", true, true, 1, 0, &digest).is_err());
        edit.kind = Kind::File; edit.path = "Docs/a.bin".into();
        let (off, split) = upsert_rules_with_pack(&binding, &on, &split, &root, &edit, TriBoolChoice::Off)?;
        assert!(!off.resolve(&binding, "Docs/a.bin", true, true).unwrap().pack);
        assert!(off.resolve(&binding, "Docs/b.bin", true, true).unwrap().pack);
        let snapshot = build_snapshot_json("workspace_explorer", "ordinary_configuration_preview_only", false, true, &off, &ManagedWriteRecipe::policy_digest(&off).unwrap(), 0, &split, 0, &root, Some("Docs/a.bin"))?;
        assert_eq!(snapshot["rules"][0]["pack"], "on");
        assert_eq!(snapshot["rules"][1]["pack"], "off");
        assert_eq!(snapshot["target"]["effective"]["pack"], false);
        assert_eq!(snapshot["processor_write_active"], false);
        assert_eq!(snapshot["split_execution_active"], false);
        assert_eq!(snapshot["configuration_saved"], false);
        let (inherit, split) = upsert_rules_with_pack(&binding, &off, &split, &root, &edit, TriBoolChoice::Inherit)?;
        assert!(inherit.resolve(&binding, "Docs/a.bin", true, true).unwrap().pack);
        let default = ProcessorDefaultEditInput { expected_revision: 0, expected_split_revision: 0,
            compression: PCompression::Off, content_crypt: false, self_preview: false, split: SplitSettingV2::Off };
        let (all, _) = default_rules_with_pack(&binding, &inherit, &split, &default, true)?;
        assert!(all.resolve(&binding, "Other/a.bin", true, true).unwrap().pack);
        assert_eq!(all.rules(), inherit.rules());
        edit.expected_split_revision = 1;
        assert!(upsert_rules_with_pack(&binding, &inherit, &split, &root, &edit, TriBoolChoice::Off).is_err());
        let wrong = Binding::new("native", "other", "owned").unwrap();
        assert!(default_rules_with_pack(&wrong, &inherit, &split, &default, true).is_err());
        Ok(())
    }

    use crate::local_managed_repository::ProcessorCompressionObserved;

    #[test]
    fn ordinary_processor_preview_refuses_mutation_without_bound_transport() -> Result<()> {
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
        let workspace=base.join("w");let state=base.join("s");
        security::create_private(&workspace)?;security::create_private(&state)?;
        let before=workspace_explorer_policy_get(&workspace,&state,None)?;
        assert_eq!(before["activated"],false);assert_eq!(before["processor_write_active"],false);
        assert_eq!(before["configuration_saved"],false);assert_eq!(before["key_ready"],false);
        assert_eq!(before["split_execution_active"],false);
        let denied=workspace_explorer_policy_set_default(&workspace,&state,ProcessorDefaultEditInput{
            expected_revision:0,expected_split_revision:0,compression:PCompression::Gzip,content_crypt:false,
            self_preview:false,split:SplitSettingV2::Off},None);
        assert!(denied.is_err());
        assert_eq!(workspace_explorer_policy_get(&workspace,&state,None)?,before);
        assert!(fs::read_dir(&state)?.next().is_none());
        assert!(fs::symlink_metadata(state.join("sync.request")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
        Ok(())
    }

    #[test]
    fn managed_processor_active_floor_retains_exact_current_owner() -> Result<()> {
        use crate::local_managed_repository::DurableProcessorActivationOwner;
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
        let workspace=base.join("w");security::create_private(&workspace)?;
        let workspace=workspace.canonicalize()?;let repository=base.join("r");let state=base.join("s");
        let id=random_id()?;
        let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),
            binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,
            repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Raw,content_crypt:false};
        let master=Zeroizing::new("synthetic-current-processor-floor-test".to_owned());
        let key=keys(&public,&master)?;
        let authority=profile_authority(workspace.clone(),repository.clone(),&public,None,true)?;
        let object=LocalManagedRepository::initialize(&repository,public.binding.clone(),&public.repo_id,&authority)?;
        object.initialize_catalog(&key.catalog)?;write_new(&public_path(&repository),&public)?;drop(object);
        new_profile_state(&state,workspace,repository,public)?;
        let session=ManagedSession::open_owned_master(&state,master)?;
        let applied=session.processor_policy_set_default(ProcessorDefaultEditInput{expected_revision:0,
            expected_split_revision:0,compression:PCompression::Gzip,content_crypt:false,self_preview:false,
            split:SplitSettingV2::Off},None)?;
        assert_eq!(applied["policy_revision"],1);
        let (_,pointer,_)=session.load_managed_policy_state()?;let pointer=pointer.context("fixture floor")?;
        assert!(opaque(pointer.owner_scope())&&opaque(pointer.owner_epoch()));
        let grant=ActiveSessionGrant::new(&session,pointer.clone())?;
        assert_eq!(grant.dir,grant.dir.canonicalize()?);
        let canonical=security::identity(&grant.dir,true)?;
        assert_eq!(grant.physical,canonical);
        assert!(grant.permits_control(&grant.dir,&canonical,&pointer));
        // The historical repository spelling (two colon separators) must
        // never qualify a control grant even for the same actual Win32 ID.
        let (volume,file_id)=canonical.split_once(':').context("canonical control identity")?;
        ensure!(volume.len()==8&&file_id.len()==16,"canonical control identity shape");
        let legacy=format!("{:x}:{:x}:{:x}",u32::from_str_radix(volume,16)?,
            u32::from_str_radix(&file_id[..8],16)?,u32::from_str_radix(&file_id[8..],16)?);
        assert!(!grant.permits_control(&grant.dir,&legacy,&pointer));
        let policy_store=LocalProcessorPolicyStore::open(session.policy_dir(),session.profile.public.binding.clone(),session.legacy_default_effective())?;
        let reader=ProcessorControlReader::open(grant.dir.clone(),&session.keys.catalog,&policy_store,&grant)?;
        assert_eq!(reader.current_activation(),Some(pointer.clone()));
        let wrong=ProcessorActivationPointer::new(pointer.binding().clone(),pointer.repo_id().into(),
            "invalid-owner".into(),pointer.owner_epoch().into(),pointer.control_generation(),pointer.catalog_generation(),
            pointer.catalog_digest().into(),pointer.policy_revision(),pointer.policy_digest().into(),pointer.policy_bytes());
        assert!(ActiveSessionGrant::new(&session,wrong).is_err());
        // A held control root must not qualify a different physical directory.
        assert!(!grant.permits_control(&session.policy_dir(),&grant.physical,&pointer));
        assert_eq!(reader.current_activation(),Some(pointer));
        Ok(())
    }

    #[test]
    fn selected_fresh_active_processor_holds_before_index_or_raw_upload() -> Result<()> {
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
        let workspace=base.join("w");security::create_private(&workspace)?;let workspace=workspace.canonicalize()?;
        let repository=base.join("r");let state=base.join("s");let id=random_id()?;
        let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),
            binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,
            repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Raw,content_crypt:false};
        let master=Zeroizing::new("synthetic-selected-processor-hold".to_owned());let key=keys(&public,&master)?;
        let authority=profile_authority(workspace.clone(),repository.clone(),&public,None,true)?;
        let object=LocalManagedRepository::initialize(&repository,public.binding.clone(),&public.repo_id,&authority)?;
        let genesis=object.initialize_catalog(&key.catalog)?;write_new(&public_path(&repository),&public)?;drop(object);
        new_profile_state(&state,workspace.clone(),repository.clone(),public)?;
        let session=ManagedSession::open_owned_master(&state,master)?;
        session.ensure_selected_processor_legacy()?; // ordinary legacy selected semantics retained.
        session.processor_policy_set_default(ProcessorDefaultEditInput{expected_revision:0,expected_split_revision:0,
            compression:PCompression::Gzip,content_crypt:true,self_preview:false,split:SplitSettingV2::Off},None)?;
        fs::create_dir(workspace.join("Docs"))?;let raw=b"owned synthetic selected plaintext must not publish raw";
        fs::write(workspace.join("Docs/item.bin"),raw)?;
        let names=|p:&Path|->Result<Vec<std::ffi::OsString>>{let mut n=fs::read_dir(p)?.map(|e|e.map(|e|e.file_name())).collect::<std::io::Result<Vec<_>>>()?;n.sort();Ok(n)};
        let before_root=names(&workspace)?;let before_state=names(&state)?;
        let repo=LocalManagedRepository::open(&repository,session.profile.public.binding.clone(),&session.profile.public.repo_id,&session.authority)?;
        let g=repo.catalog_latest(&session.keys.catalog)?;assert_eq!(g,genesis.generation());
        let before_cat=serde_json::to_vec(&repo.read_catalog(g,&session.keys.catalog)?)?;
        let once=session.selected_sync_fresh_once("Docs/item.bin",1,g).err().context("selected once should hold")?;
        let batch=session.selected_sync_fresh_batch(1,g).err().context("selected batch should hold")?;
        assert!(once.to_string().contains("active processor policy is not qualified"));
        assert!(batch.to_string().contains("active processor policy is not qualified"));
        assert_eq!(names(&workspace)?,before_root);assert_eq!(names(&state)?,before_state);
        assert_eq!(fs::read(workspace.join("Docs/item.bin"))?,raw);
        assert_eq!(repo.catalog_latest(&session.keys.catalog)?,g);
        assert_eq!(serde_json::to_vec(&repo.read_catalog(g,&session.keys.catalog)?)?,before_cat);
        Ok(())
    }

    #[test]
    fn managed_processor_partial_pair_holds_before_sync_index_or_catalog_mutation() -> Result<()> {
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
        let workspace=base.join("w");security::create_private(&workspace)?;let workspace=workspace.canonicalize()?;
        let repository=base.join("r");let state=base.join("s");let id=random_id()?;
        let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),
            binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,
            repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Raw,content_crypt:false};
        let master=Zeroizing::new("synthetic-partial-processor-floor-test".to_owned());
        let key=keys(&public,&master)?;
        let authority=profile_authority(workspace.clone(),repository.clone(),&public,None,true)?;
        let object=LocalManagedRepository::initialize(&repository,public.binding.clone(),&public.repo_id,&authority)?;
        object.initialize_catalog(&key.catalog)?;write_new(&public_path(&repository),&public)?;drop(object);
        new_profile_state(&state,workspace.clone(),repository.clone(),public)?;
        let session=ManagedSession::open_owned_master(&state,master.clone())?;
        session.processor_policy_set_default(ProcessorDefaultEditInput{expected_revision:0,expected_split_revision:0,
            compression:PCompression::Gzip,content_crypt:false,self_preview:false,split:SplitSettingV2::Off},None)?;
        let (_,pointer,split)=session.load_managed_policy_state()?;let pointer=pointer.context("fixture rev1 floor")?;
        assert_eq!(split.revision(),0);let prior_control=read_control_generation(&session.control_dir(),pointer.control_generation())?;
        let store=LocalProcessorPolicyStore::open(session.policy_dir(),session.profile.public.binding.clone(),session.legacy_default_effective())?;
        let next=Policy::new(session.profile.public.binding.clone(),Effective{compress:PCompression::Zstd,..Effective::default()},vec![])?;
        // Deliberately reproduce an interrupted pair after the first durable
        // write; do not inject a global/production failure or replay old work.
        let partial=store.apply(1,Some(next),true)?.context("fixture partial policy")?;
        assert_eq!(partial.revision(),2);
        let partial_bytes=serde_json::to_vec(&partial)?;
        fs::write(workspace.join("pending.bin"),b"synthetic pending source")?;
        fs::create_dir(workspace.join("pending-dir"))?;
        let names=|p:&Path|->Result<Vec<std::ffi::OsString>>{let mut n=fs::read_dir(p)?.map(|e|e.map(|e|e.file_name())).collect::<std::io::Result<Vec<_>>>()?;n.sort();Ok(n)};
        let before_names=names(&workspace)?;let state_names=names(&state)?;
        let repo=LocalManagedRepository::open(&repository,session.profile.public.binding.clone(),&session.profile.public.repo_id,&session.authority)?;
        let g=repo.catalog_latest(&session.keys.catalog)?;let cat=serde_json::to_vec(&repo.read_catalog(g,&session.keys.catalog)?)?;
        drop(repo);drop(store);drop(session);
        let reopened=ManagedSession::open_owned_master(&state,master)?;
        assert!(reopened.processor_policy_get(None).is_err());
        assert!(reopened.active_write_recipe("pending.bin",&"b".repeat(64)).is_err());
        assert!(reopened.sync_once().is_err());
        assert!(reopened.selected_sync_fresh_once("Docs/item.bin",1,g).is_err());
        assert!(reopened.selected_sync_fresh_batch(1,g).is_err());
        assert!(reopened.execute(Action::Put{path:"pending.bin".into(),expected:g}).is_err());
        assert!(reopened.execute(Action::MakeDirectory{path:"pending-dir".into(),expected:g}).is_err());
        assert!(reopened.processor_policy_set_default(ProcessorDefaultEditInput{expected_revision:1,expected_split_revision:0,
            compression:PCompression::Off,content_crypt:false,self_preview:false,split:SplitSettingV2::Off},None).is_err());
        assert_eq!(names(&workspace)?,before_names);assert_eq!(names(&state)?,state_names);
        assert_eq!(fs::read(workspace.join("pending.bin"))?,b"synthetic pending source");
        assert_eq!(read_control_generation(&reopened.control_dir(),pointer.control_generation())?,prior_control);
        assert_eq!(latest_control_generation(&reopened.split_dir())?,0);
        let store=LocalProcessorPolicyStore::open(reopened.policy_dir(),reopened.profile.public.binding.clone(),reopened.legacy_default_effective())?;
        assert_eq!(serde_json::to_vec(&store.load()?)?,partial_bytes);
        let repo=LocalManagedRepository::open(&repository,reopened.profile.public.binding.clone(),&reopened.profile.public.repo_id,&reopened.authority)?;
        assert_eq!(repo.catalog_latest(&reopened.keys.catalog)?,g);
        assert_eq!(serde_json::to_vec(&repo.read_catalog(g,&reopened.keys.catalog)?)?,cat);
        Ok(())
    }

    #[test]
    fn managed_session_per_subfolder_and_file_processor_rules_execute_mixed_sync_and_put() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?.join("root");
        crate::managed_local_security::create_private(&base)?;
        let ws_a = base.join("ws-a");
        let ws_b = base.join("ws-b");
        let repo_dir = base.join("repo");
        let state_a = base.join("state-a");
        let state_b = base.join("state-b");
        fs::create_dir(&ws_a)?;
        fs::create_dir(&ws_b)?;

        let master = Zeroizing::new("synthetic-per-subfolder-policy-master-key-2026".to_owned());
        std::env::set_var(MASTER_ENV, master.as_str());
        run(&state_a, Action::Init {
            workspace: ws_a.clone(),
            repository: repo_dir.clone(),
            compression: Compression::Raw,
            content_crypt: false,
        })?;
        std::env::set_var(MASTER_ENV, master.as_str());
        run(&state_b, Action::Attach {
            workspace: ws_b.clone(),
            repository: repo_dir.clone(),
        })?;

        let session_a = ManagedSession::open_owned_master(&state_a, master.clone())?;
        let session_b = ManagedSession::open_owned_master(&state_b, master.clone())?;

        // Initially unactivated: revision 0, default Off + Clear.
        let init_snap = session_a.processor_policy_get(None)?;
        assert_eq!(init_snap["activated"], false);
        assert_eq!(init_snap["processor_write_active"], false);
        assert_eq!(init_snap["split_configured"], false);
        assert_eq!(init_snap["split_execution_active"], false);
        assert_eq!(init_snap["policy_revision"], 0);
        assert_eq!(init_snap["default"]["compression"], "off");
        assert_eq!(init_snap["default"]["content_crypt"], false);

        // Prepare mixed subfolders and files in ws-a:
        // 1. plain_root.txt -> inherits workspace default (Raw, Clear)
        // 2. Docs/secret.txt -> Docs directory rule (Gzip + Crypt)
        // 3. Docs/Public/open.txt -> nested Docs/Public directory override (Off + Clear)
        // 4. Docs/Public/vip.txt -> exact file override inside Docs/Public (Zstd + Crypt)
        fs::create_dir_all(ws_a.join("Docs").join("Public"))?;
        let p_root = b"root plain bytes ".repeat(128);
        let p_secret = b"docs secret compressed encrypted bytes ".repeat(256);
        let p_open = b"docs public nested clear override bytes ".repeat(128);
        let p_vip = b"docs public exact file zstd crypt override ".repeat(256);
        fs::write(ws_a.join("plain_root.txt"), &p_root)?;
        fs::write(ws_a.join("Docs/secret.txt"), &p_secret)?;
        fs::write(ws_a.join("Docs/Public/open.txt"), &p_open)?;
        fs::write(ws_a.join("Docs/Public/vip.txt"), &p_vip)?;

        // Configure rules via CAS revisions 0 -> 1 -> 2 -> 3:
        let s1 = session_a.processor_policy_set_rule(
            ProcessorRuleEditInput {
                expected_revision: 0,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Docs".into(),
                compression: CompressionChoice::Set(PCompression::Gzip),
                content_crypt: TriBoolChoice::On,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Set(SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: DEFAULT_SPLIT_THRESHOLD_BYTES,
                    part_bytes: DEFAULT_SPLIT_PART_BYTES,
                }),
            },
            Some(ws_a.join("Docs").to_str().unwrap()),
        )?;
        assert_eq!(s1["policy_revision"], 1);
        assert_eq!(s1["split_revision"], 1);
        assert_eq!(s1["target"]["effective"]["compression"], "gzip");
        assert_eq!(s1["target"]["effective"]["content_crypt"], true);
        assert_eq!(s1["target"]["effective"]["split_mode"], "rclone_simple_json");
        assert_eq!(s1["processor_write_active"], true);
        assert_eq!(s1["split_configured"], true);
        assert_eq!(s1["split_execution_active"], false);
        assert_eq!(s1["split_execution_scope"], "configuration_only");

        // Stale CAS revision 0 must fail closed!
        assert!(session_a
            .processor_policy_set_rule(
                ProcessorRuleEditInput {
                    expected_revision: 0,
                    expected_split_revision: 1,
                    kind: Kind::Directory,
                    path: "Docs/Public".into(),
                    compression: CompressionChoice::Set(PCompression::Off),
                    content_crypt: TriBoolChoice::Off,
                    self_preview: TriBoolChoice::Inherit,
                    split: SplitChoice::Set(SplitSettingV2::Off),
                },
                None,
            )
            .is_err());

        let s2 = session_a.processor_policy_set_rule(
            ProcessorRuleEditInput {
                expected_revision: 1,
                expected_split_revision: 1,
                kind: Kind::Directory,
                path: "Docs/Public".into(),
                compression: CompressionChoice::Set(PCompression::Off),
                content_crypt: TriBoolChoice::Off,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Set(SplitSettingV2::Off),
            },
            None,
        )?;
        assert_eq!(s2["policy_revision"], 2);
        assert_eq!(s2["split_revision"], 2);

        let s3 = session_a.processor_policy_set_rule(
            ProcessorRuleEditInput {
                expected_revision: 2,
                expected_split_revision: 2,
                kind: Kind::File,
                path: "Docs/Public/vip.txt".into(),
                compression: CompressionChoice::Set(PCompression::Zstd),
                content_crypt: TriBoolChoice::On,
                self_preview: TriBoolChoice::On,
                split: SplitChoice::Inherit,
            },
            Some("Docs/Public/vip.txt"),
        )?;
        assert_eq!(s3["policy_revision"], 3);
        assert_eq!(s3["target"]["effective"]["compression"], "zstd");
        assert_eq!(s3["target"]["effective"]["content_crypt"], true);

        // Execute SyncOnce on ws-a!
        let sync_a = session_a.sync_once()?;
        assert_eq!(sync_a.uploaded, 4);
        assert!(sync_a.conflicts.is_empty() && sync_a.deferred.is_empty());

        // Inspect actual authenticated catalog records in repository to prove
        // each subfolder/file was physically stored with its exact configured format!
        let repo = LocalManagedRepository::open(
            &session_a.profile.repository,
            session_a.profile.public.binding.clone(),
            &session_a.profile.public.repo_id,
            &session_a.authority,
        )?;
        let g = repo.catalog_latest(&session_a.keys.catalog)?;
        let cat = repo.read_catalog(g, &session_a.keys.catalog)?;
        let inspect = |rel: &str| -> Result<(ProcessorCompressionObserved, bool, u64)> {
            let f = cat.file_by_path(rel).context("missing synced file")?;
            let out = repo.current_processor_outcome(&f.id, &f.path, &session_a.keys.manifest, &session_a.keys.catalog)?;
            Ok((out.compression, out.content_encrypted, out.record_policy_revision))
        };
        assert_eq!(inspect("plain_root.txt")?, (ProcessorCompressionObserved::Raw, false, 4));
        assert_eq!(inspect("Docs/secret.txt")?, (ProcessorCompressionObserved::Gzip, true, 4));
        assert_eq!(inspect("Docs/Public/open.txt")?, (ProcessorCompressionObserved::Raw, false, 4));
        assert_eq!(inspect("Docs/Public/vip.txt")?, (ProcessorCompressionObserved::Zstd, true, 4));

        // Verify Explorer glyph vector witness via ProcessorControlReader!
        assert_eq!(session_a.current_item_processor_glyphs("plain_root.txt")?, Some(vec![]));
        assert_eq!(session_a.current_item_processor_glyphs("Docs/secret.txt")?, Some(vec![(3, 241), (4, 242), (6, 244)]));
        assert_eq!(session_a.current_item_processor_glyphs("Docs/Public/open.txt")?, Some(vec![]));
        assert_eq!(session_a.current_item_processor_glyphs("Docs/Public/vip.txt")?, Some(vec![(3, 241), (4, 242), (6, 244)]));

        // Verify explorer-processor-policy.json was also written and verified!
        let explorer_cfg = crate::cloud::load_verified_explorer_processor_policy(&state_a)?.expect("explorer policy present");
        assert_eq!(explorer_cfg.policy.revision(), 3);

        // SyncOnce on second attached workspace ws-b must download and transparently decode all 4 mixed-format files!
        let sync_b = session_b.sync_once()?;
        assert_eq!(sync_b.downloaded, 4);
        assert_eq!(fs::read(ws_b.join("plain_root.txt"))?, p_root);
        assert_eq!(fs::read(ws_b.join("Docs/secret.txt"))?, p_secret);
        assert_eq!(fs::read(ws_b.join("Docs/Public/open.txt"))?, p_open);
        assert_eq!(fs::read(ws_b.join("Docs/Public/vip.txt"))?, p_vip);

        // Remove Docs/Public/vip.txt override and verify it inherits Docs/Public (Off + Clear) on next update!
        let s4 = session_a.processor_policy_remove_rule(3, 2, Kind::File, "Docs/Public/vip.txt", Some("Docs/Public/vip.txt"))?;
        assert_eq!(s4["policy_revision"], 4);
        assert_eq!(s4["target"]["effective"]["compression"], "off");
        assert_eq!(s4["target"]["effective"]["content_crypt"], false);
        assert_eq!(s4["split_execution_active"], false);

        // The independent manual Put path must actually use the new frozen
        // recipe after removal of the file override (not merely display it).
        let next_bytes=b"manual put after file override removal; raw clear ".repeat(137);
        fs::write(ws_a.join("Docs/Public/vip.txt"),&next_bytes)?;
        let before_put=repo.catalog_latest(&session_a.keys.catalog)?;
        let put=session_a.execute(Action::Put{path:"Docs/Public/vip.txt".into(),expected:before_put})?;
        assert_eq!(put["status"],"committed");
        let after_put=repo.catalog_latest(&session_a.keys.catalog)?;
        assert_eq!(after_put,before_put.checked_add(1).context("fixture generation overflow")?);
        assert_eq!(put["generation"],after_put);
        let after=repo.read_catalog(after_put,&session_a.keys.catalog)?;
        let vip=after.file_by_path("Docs/Public/vip.txt").context("manual Put record missing")?;
        let out=repo.current_processor_outcome(&vip.id,&vip.path,&session_a.keys.manifest,&session_a.keys.catalog)?;
        assert_eq!((out.compression,out.content_encrypted,out.record_policy_revision),(ProcessorCompressionObserved::Raw,false,5));
        assert_eq!(out.source_size,next_bytes.len() as u64);
        assert_eq!(out.source_digest,blake3::hash(&next_bytes).to_hex().to_string());
        let readback=session_b.sync_once()?;
        // Peer already has a verified prior baseline: this is an existing-file
        // remote replacement, not the absent-file download metric.
        assert_eq!(readback.downloaded,0,"peer update unexpectedly counted as a new file: {readback:?}");
        assert_eq!(readback.local_updates,1,"peer existing-file replacement report: {readback:?}");
        assert!(readback.conflicts.is_empty()&&readback.deferred.is_empty(),"peer replacement not clean: {readback:?}");
        assert_eq!(fs::read(ws_b.join("Docs/Public/vip.txt"))?,next_bytes);
        assert_eq!(fs::read(ws_b.join("Docs/secret.txt"))?,p_secret);
        assert_eq!(fs::read(ws_b.join("Docs/Public/open.txt"))?,p_open);
        assert_eq!(fs::read(ws_b.join("plain_root.txt"))?,p_root);
        Ok(())
    }
}
