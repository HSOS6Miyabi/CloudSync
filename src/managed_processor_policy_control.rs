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
        Compression as PCompression, Effective, Kind,
        LocalProcessorPolicyStore, ManagedWriteRecipe, NameMode, Patch, Policy, Preview, Rule,
    },
};

pub const DEFAULT_SPLIT_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_SPLIT_PART_BYTES: u64 = 256 * 1024 * 1024;
pub const SPLIT_PART_GRANULARITY_BYTES: u64 = 4 * 1024 * 1024;
pub const MIN_SPLIT_PART_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_SPLIT_PART_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

/// Resolve an optional split byte limit supplied either directly in bytes or in MiB.
pub fn resolve_split_byte_arg(
    bytes: Option<u64>,
    mib: Option<u64>,
    label: &str,
) -> Result<Option<u64>> {
    match (bytes, mib) {
        (Some(_), Some(_)) => anyhow::bail!("cannot specify both {label} in bytes and MiB"),
        (Some(b), None) => Ok(Some(b)),
        (None, Some(m)) => {
            let converted = m
                .checked_mul(1024 * 1024)
                .with_context(|| format!("{label} MiB value overflows u64"))?;
            Ok(Some(converted))
        }
        (None, None) => Ok(None),
    }
}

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
        let format = match raw.trim().to_ascii_lowercase().as_str() {
            "inherit" => return Ok(Self::Inherit),
            "off" | "none" => return Ok(Self::Set(SplitSettingV2::Off)),
            "rclone" | "rclone_simple_json" | "rclone-simple-json" => SplitFormatV2::RcloneSimpleJson,
            "openlist" | "open_list_folder" | "open-list-folder" => SplitFormatV2::OpenListFolder,
            other => anyhow::bail!("invalid split choice: {other:?}"),
        };
        let part = part_bytes.unwrap_or(DEFAULT_SPLIT_PART_BYTES);
        ensure!(
            part >= MIN_SPLIT_PART_BYTES
                && part <= MAX_SPLIT_PART_BYTES
                && part % SPLIT_PART_GRANULARITY_BYTES == 0,
            "split part size must be a positive integer multiple of 4 MiB"
        );
        let threshold = threshold_bytes.unwrap_or(if part > DEFAULT_SPLIT_THRESHOLD_BYTES {
            part
        } else {
            DEFAULT_SPLIT_THRESHOLD_BYTES
        });
        ensure!(
            threshold >= part,
            "split threshold must be greater than or equal to split part size"
        );
        ensure!(
            threshold <= i64::MAX as u64,
            "split threshold exceeds maximum supported size"
        );
        Ok(Self::Set(SplitSettingV2::Configured {
            format,
            threshold_bytes: threshold,
            part_bytes: part,
        }))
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
    pub compression_level: Option<i8>,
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
    pub compression_level: Option<i8>,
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

#[cfg(windows)]
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
#[cfg(windows)]
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;

#[cfg(windows)]
fn is_cloud_filter_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReparsePolicy {
    Reject,
    CloudPlaceholder,
    LocalExcludedPlaceholder,
}

#[cfg(windows)]
fn inspect_ordinary_path_handle(
    path: &Path,
    expect_dir: bool,
    reparse_policy: ReparsePolicy,
) -> Result<String> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .with_context(|| format!("inspect ordinary workspace path {}", path.display()))?;

    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    let tag_ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as _,
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    ensure!(tag_ok != 0, "cannot inspect local file attributes");
    let is_dir = (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    ensure!(is_dir == expect_dir, "unsafe local file type");
    if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        match reparse_policy {
            ReparsePolicy::Reject => anyhow::bail!("reparse point target is not permitted"),
            ReparsePolicy::CloudPlaceholder => {
                ensure!(
                    is_cloud_filter_reparse_tag(tag_info.ReparseTag),
                    "reparse point target is not permitted"
                );
            }
            ReparsePolicy::LocalExcludedPlaceholder => {
                ensure!(
                    is_cloud_filter_reparse_tag(tag_info.ReparseTag)
                        && (tag_info.FileAttributes & (0x1000 | 0x40000 | 0x400000)) == 0
                        && crate::cloud::is_local_excluded_handle(&file),
                    "reparse point target is not permitted"
                );
            }
        }
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let id_ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    ensure!(id_ok != 0, "cannot verify local file identity");
    Ok(format!(
        "{:08x}:{:08x}{:08x}",
        info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
    ))
}

#[cfg(not(windows))]
fn inspect_ordinary_path_handle(
    path: &Path,
    expect_dir: bool,
    _reparse_policy: ReparsePolicy,
) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir() == expect_dir,
        "unsafe local file type"
    );
    Ok(path.canonicalize()?.to_string_lossy().into_owned())
}

fn display_workspace_root(path: &Path) -> String {
    crate::workspace_paths::strip_verbatim_prefix(path)
        .to_string_lossy()
        .into_owned()
}

fn validate_ordinary_workspace_root(workspace_root: &Path) -> Result<(PathBuf, String)> {
    let meta = fs::symlink_metadata(workspace_root)
        .with_context(|| format!("workspace root unavailable: {}", workspace_root.display()))?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "workspace root must be an ordinary directory"
    );
    let phys_id = inspect_ordinary_path_handle(workspace_root, true, ReparsePolicy::CloudPlaceholder)?;
    let canon = workspace_root
        .canonicalize()
        .context("workspace root unavailable")?;
    let root_id = blake3::hash(phys_id.as_bytes()).to_hex().to_string();
    Ok((canon, root_id))
}

fn is_allowed_ordinary_state_layout(root_canon: &Path, state_canon: &Path) -> bool {
    crate::workspace_paths::validate_ordinary_state_layout(root_canon, state_canon).is_ok()
}

fn validate_ordinary_state_dir(
    root_canon: &Path,
    state_dir: &Path,
    create_if_missing: bool,
) -> Result<(PathBuf, String, bool)> {
    let is_reserved_internal_path = |state_path: &Path| -> bool {
        let expected = root_canon.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        state_path
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
    };
    let owned_internal_allowed = |state_path: &Path| -> bool {
        is_reserved_internal_path(state_path) && crate::cloud::owned_root(root_canon).unwrap_or(false)
    };
    let check_internal_work_parent = |state_path: &Path| -> Result<()> {
        let work_dir = root_canon.join(crate::model::WORK);
        if is_reserved_internal_path(state_path) {
            match fs::symlink_metadata(&work_dir) {
                Ok(m) => {
                    ensure!(
                        m.is_dir() && !m.file_type().is_symlink(),
                        "invalid workspace internal metadata directory"
                    );
                    let policy = if owned_internal_allowed(state_path) {
                        ReparsePolicy::LocalExcludedPlaceholder
                    } else {
                        ReparsePolicy::Reject
                    };
                    inspect_ordinary_path_handle(&work_dir, true, policy)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    };

    match fs::symlink_metadata(state_dir) {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "state directory must be an ordinary directory"
            );
            let state_canon = state_dir
                .canonicalize()
                .context("state directory unavailable")?;
            ensure!(
                is_allowed_ordinary_state_layout(root_canon, &state_canon),
                "workspace and state must be disjoint or use the reserved internal index directory"
            );
            let reparse_policy = if owned_internal_allowed(&state_canon) {
                ReparsePolicy::LocalExcludedPlaceholder
            } else {
                ReparsePolicy::Reject
            };
            // Inspect `state_dir` itself (with FILE_FLAG_OPEN_REPARSE_POINT) so a
            // junction disguised as the reserved internal path is still rejected.
            let phys_id = inspect_ordinary_path_handle(state_dir, true, reparse_policy)?;
            check_internal_work_parent(&state_canon)?;
            let state_id = blake3::hash(phys_id.as_bytes()).to_hex().to_string();
            Ok((state_canon, state_id, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let proposed = crate::model::proposed_path(state_dir)
                .with_context(|| format!("state directory unavailable: {}", state_dir.display()))?;
            ensure!(
                is_allowed_ordinary_state_layout(root_canon, &proposed),
                "workspace and state must be disjoint or use the reserved internal index directory"
            );
            check_internal_work_parent(&proposed)?;
            if create_if_missing {
                fs::create_dir_all(&proposed)?;
                let state_canon = proposed
                    .canonicalize()
                    .context("state directory unavailable after creation")?;
                let reparse_policy = if owned_internal_allowed(&state_canon) {
                    ReparsePolicy::LocalExcludedPlaceholder
                } else {
                    ReparsePolicy::Reject
                };
                check_internal_work_parent(&state_canon)?;
                let phys_id = inspect_ordinary_path_handle(&proposed, true, reparse_policy)?;
                let state_id = blake3::hash(phys_id.as_bytes()).to_hex().to_string();
                Ok((state_canon, state_id, true))
            } else {
                let fallback_id = blake3::hash(proposed.to_string_lossy().to_lowercase().as_bytes())
                    .to_hex()
                    .to_string();
                Ok((proposed, fallback_id, false))
            }
        }
        Err(e) => Err(e.into()),
    }
}

fn canonical_relative_rule_path_with_options(
    workspace_root: &Path,
    raw_input: &str,
    allow_cloud_reparse: bool,
) -> Result<(String, Option<(Kind, bool)>)> {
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
            if meta.file_attributes() & 0x400 != 0 {
                ensure!(allow_cloud_reparse, "reparse point target is not permitted");
                inspect_ordinary_path_handle(candidate, meta.is_dir(), ReparsePolicy::CloudPlaceholder)?;
            }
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
                if meta.file_attributes() & 0x400 != 0 {
                    ensure!(allow_cloud_reparse, "reparse point target is not permitted");
                    inspect_ordinary_path_handle(&full, meta.is_dir(), ReparsePolicy::CloudPlaceholder)?;
                }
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
            "compression_level": policy.levels.directories.get(&k).or_else(|| policy.levels.files.get(&k)).copied().map(i16::from).unwrap_or(-1),
            "content_crypt": crypt_str,
            "pack": TriBoolChoice::from_option(r1.and_then(|r| r.patch.pack)),
            "self_preview": preview_str_choice,
            "split_mode": sp_mode,
            "split_threshold_bytes": sp_thresh,
            "split_part_bytes": sp_part,
        }));
    }

    let is_managed = execution_scope == "managed_local_sync_and_put";
    let is_wps_backend = execution_scope == "wps_storage_transforms";
    let is_wps = is_wps_backend || execution_scope == "storage_transforms";
    let is_direct_s3 = execution_scope == "direct_s3_pack_split_route";
    let wps_pack_caps = crate::wps::remote_data_pack::ordinary_data_pack_capabilities();
    let ordinary_data_pack_json = if is_wps_backend {
        serde_json::json!({
            "experimental": wps_pack_caps.experimental,
            "domain": "data",
            // The adapter implements bounded authenticated member I/O. It is
            // not yet wired to the registered sync/hydrate owner's exact
            // logical path/catalog selection. Do not advertise activation
            // from backend implementation flags alone.
            "adapter_read_implemented": wps_pack_caps.read_qualified,
            "adapter_hydrate_implemented": wps_pack_caps.hydrate_qualified,
            "read_qualified": false,
            "hydrate_qualified": false,
            "read_hold_reason": "registered_owner_catalog_path_read_route_unqualified",
            "strict_206_range_read": wps_pack_caps.strict_206_range_read,
            "max_member_range_bytes": wps_pack_caps.max_member_range_bytes,
            "writer_qualified": wps_pack_caps.writer_qualified,
            "atomic_provider_cas": wps_pack_caps.atomic_provider_cas,
            "gc_qualified": wps_pack_caps.physical_gc_qualified,
            "writer_hold_reason": crate::wps::remote_data_pack::WPS_ORDINARY_DATA_PACK_WRITER_HOLD,
        })
    } else if is_direct_s3 || is_managed {
        serde_json::json!({
            "experimental": true,
            "domain": "data",
            "read_qualified": true,
            "hydrate_qualified": true,
            "writer_qualified": true,
            "gc_qualified": false,
        })
    } else {
        serde_json::json!({
            "experimental": true,
            "domain": "data",
            "read_qualified": false,
            "hydrate_qualified": false,
            "writer_qualified": false,
            "gc_qualified": false,
        })
    };
    let split_configured = !matches!(split.default_setting(), SplitSettingV2::Off)
        || split.rules().iter().any(|r| !matches!(r.setting, SplitSettingV2::Off));
    let resolve_key_ready = if is_managed { key_ready } else { true };

    let target_json = if let Some(raw_target) = target.filter(|s| !s.trim().is_empty()) {
        let (rel, observed) =
            canonical_relative_rule_path_with_options(workspace_root, raw_target, !is_managed)?;
        if rel.is_empty() {
            let preview_route = split.default_setting().preview_route(def, resolve_key_ready)?;
            serde_json::json!({
                "requested": raw_target,
                "relative_path": "",
                "is_root": true,
                "kind": "directory",
                "exists_locally": true,
                "effective": {
                    "compression": compression_str(def.compress),
                    "compression_level": policy.levels.default,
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
                .resolve(policy.binding(), &rel, true, resolve_key_ready)
                .map_err(|e| anyhow::anyhow!("resolve processor policy for {rel}: {e}"))?;
            let eff_split = split.resolve(split.binding(), &rel)?;
            let preview_route = eff_split.preview_route(eff, resolve_key_ready)?;
            let (sp_mode, sp_thresh, sp_part) = split_fields(eff_split);
            serde_json::json!({
                "requested": raw_target,
                "relative_path": folded,
                "is_root": false,
                "kind": match kind { Kind::Directory => "directory", Kind::File => "file" },
                "exists_locally": exists_locally,
                "effective": {
                    "compression": compression_str(eff.compress),
                    "compression_level": policy.compression_level(&folded, kind == Kind::Directory),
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
        // Explorer mask: compression, content encryption, split, pack, self-preview.
        // Configuration-only backends must not offer an active switch.
        // For WPS ordinary data packing, read/hydrate is qualified via shared PackStore
        // while writer/GC stays explicitly HOLD (no atomic CAS), so pack write bit stays 0.
        "processor_mask": if is_direct_s3 {31} else if is_wps {3} else if is_managed {27} else {0},
        "pack_experimental": true,
        "ordinary_data_pack": ordinary_data_pack_json,
        "format_bound": false,
        "format_editable": is_managed || is_direct_s3 || is_wps,
        "compression_level_editable": is_managed || is_direct_s3 || is_wps,
        "format_limit_reason": if is_managed || is_direct_s3 || is_wps { "" } else { "configuration-only" },
        "configuration_saved": activated,
        "activated": (is_managed && control_generation > 0) || (is_wps && activated) || is_direct_s3,
        "processor_write_active": (is_managed && control_generation > 0) || (is_wps && activated) || is_direct_s3,
        "split_configured": split_configured,
        "split_execution_active": is_direct_s3 && split_configured,
        "split_execution_scope": if is_direct_s3 { "direct_s3_pack_split_route" } else { "configuration_only" },
        "key_ready": (is_managed || is_wps || is_direct_s3) && key_ready,
        "preview_key_assumed": !(is_managed || is_wps || is_direct_s3),
        "policy_revision": policy.revision(),
        "policy_digest": policy_digest,
        "control_generation": control_generation,
        "split_revision": split.revision(),
        "split_checksum_compatibility": if split.revision()>0 {serde_json::to_value(split.checksum_compatibility())?}else{serde_json::Value::Null},
        "split_checksum_compatibility_editable": false,
        "catalog_generation": catalog_generation,
        "workspace_root": display_workspace_root(workspace_root),
        "default": {
            "compression": compression_str(def.compress),
            "compression_level": policy.levels.default,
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
    upsert_rules_with_pack_options(binding, current_v1, current_v2, workspace_root, edit, pack, false)
}

fn upsert_rules_with_pack_options(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    workspace_root: &Path,
    edit: &ProcessorRuleEditInput,
    pack: TriBoolChoice,
    allow_cloud_reparse: bool,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    ensure!(current_v1.binding() == binding && current_v2.binding() == binding, "processor policy binding conflict");
    ensure!(current_v1.revision() == edit.expected_revision, "processor policy revision conflict");
    ensure!(current_v2.revision() == edit.expected_split_revision, "split policy revision conflict");
    let (rel, observed) =
        canonical_relative_rule_path_with_options(workspace_root, &edit.path, allow_cloud_reparse)?;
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
    let mut levels = current_v1.levels.clone();
    let old_file = levels.files.remove(&folded);
    let old_dir = levels.directories.remove(&folded);
    let (entries, old) = match edit.kind {
        Kind::File => (&mut levels.files, old_file),
        Kind::Directory => (&mut levels.directories, old_dir),
    };
    let level = match edit.compression_level {
        None => old,
        Some(-1) => None,
        // with_levels checks against the full draft, including parent rules.
        Some(n) if n >= 0 => Some(n as u8),
        _ => anyhow::bail!("invalid compression level override"),
    };
    if let Some(level) = level { entries.insert(folded.clone(), level); }
    if level.is_some() || patch.content_crypt.is_some() || patch.compress.is_some() || patch.pack.is_some() || patch.self_preview.is_some() {
        next_v1_rules.push(Rule { kind: edit.kind, path: folded.clone(), patch });
    }
    let next_v1 = current_v1.transform_rules_draft(current_v1.default_effective(), next_v1_rules)
        .map_err(|e| anyhow::anyhow!("invalid processor policy rule: {e}"))?;
    let next_v1 = with_levels(next_v1, levels)?;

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
    )?.with_checksum_compatibility_draft(current_v2.checksum_compatibility());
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
    let next_v1 = current_v1.transform_rules_draft(Effective {
        content_crypt: input.content_crypt, name: NameMode::Plain,
        compress: input.compression, pack, self_preview: input.self_preview,
    }, current_v1.rules().to_vec()).map_err(|e| anyhow::anyhow!("invalid default processor policy: {e}"))?;
    let mut levels = current_v1.levels.clone();
    if let Some(level) = input.compression_level {
        ensure!(level >= 0, "invalid default compression level");
        levels.default = level as u8;
    }
    let next_v1 = with_levels(next_v1, levels)?;
    let split_revision = if current_v2.default_setting() == input.split {
        current_v2.revision()
    } else {
        current_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(binding.clone(), split_revision, input.split, current_v2.rules().to_vec())?.with_checksum_compatibility_draft(current_v2.checksum_compatibility());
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
    remove_rule_pair_options(
        binding,
        current_v1,
        current_v2,
        workspace_root,
        expected_revision,
        expected_split_revision,
        kind,
        raw_path,
        false,
    )
}

fn remove_rule_pair_options(
    binding: &Binding,
    current_v1: &Policy,
    current_v2: &LargeFileSplitPolicyV2,
    workspace_root: &Path,
    expected_revision: u64,
    expected_split_revision: u64,
    kind: Kind,
    raw_path: &str,
    allow_cloud_reparse: bool,
) -> Result<(Policy, LargeFileSplitPolicyV2)> {
    ensure!(current_v1.binding()==binding&&current_v2.binding()==binding,"processor policy binding conflict");
    ensure!(current_v1.revision() == expected_revision, "processor policy revision conflict");
    ensure!(current_v2.revision() == expected_split_revision, "split policy revision conflict");
    let (rel, _) =
        canonical_relative_rule_path_with_options(workspace_root, raw_path, allow_cloud_reparse)?;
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
    let next_v1 = current_v1.transform_rules_draft(current_v1.default_effective(), next_v1_rules)
        .map_err(|e| anyhow::anyhow!("invalid processor policy after rule removal: {e}"))?;
    let mut levels = current_v1.levels.clone();
    levels.files.remove(&folded);
    levels.directories.remove(&folded);
    let next_v1 = with_levels(next_v1, levels)?;
    let next_v2_rules: Vec<SplitRuleV2> = current_v2.rules().iter().filter(|r| r.path != folded).cloned().collect();
    let next_v2_rev = if current_v2.rules() == next_v2_rules.as_slice() {
        current_v2.revision()
    } else {
        current_v2.revision().checked_add(1).context("split revision overflow")?
    };
    let next_v2 = LargeFileSplitPolicyV2::new(binding.clone(), next_v2_rev, current_v2.default_setting(), next_v2_rules)?.with_checksum_compatibility_draft(current_v2.checksum_compatibility());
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
        let (state,profile)=self.session.read_current_profile()?;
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
        crate::cloud::write_verified_processor_snapshot(
            &self.state,
            policy.clone(),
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
        let (state, current_profile) = self.read_current_profile()?;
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
                crate::cloud::write_verified_processor_snapshot(
                    &self.state,
                    saved_v1.clone(),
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
        let (state, current_profile) = self.read_current_profile()?;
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
        self.processor_policy_set_rule_with_pack(edit, TriBoolChoice::Inherit, target)
    }

    pub fn processor_policy_set_rule_with_pack(
        &self,
        edit: ProcessorRuleEditInput,
        pack: TriBoolChoice,
        target: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (cur_v1, _, cur_v2) = self.load_managed_policy_state()?;
        let (next_v1, next_v2) =
            upsert_rules_with_pack(&self.profile.public.binding, &cur_v1, &cur_v2, &self.profile.workspace, &edit, pack)?;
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
        self.processor_policy_set_default_with_pack(input, TriBoolChoice::Inherit, target)
    }

    pub fn processor_policy_set_default_with_pack(
        &self,
        input: ProcessorDefaultEditInput,
        pack: TriBoolChoice,
        target: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (cur_v1, _, cur_v2) = self.load_managed_policy_state()?;
        let next_pack = pack.into_option().unwrap_or(cur_v1.default_effective().pack);
        let (next_v1, next_v2) =
            default_rules_with_pack(&self.profile.public.binding, &cur_v1, &cur_v2, &input, next_pack)?;
        self.commit_managed_policy_pair(input.expected_revision, next_v1, input.expected_split_revision, next_v2, target)
    }
}

// ---- Ordinary desktop workspace Explorer processor policy controller ----

enum StorageBinding {
    None,
    TransformConfig {
        backend: String,
        path: PathBuf,
        doc: serde_json::Value,
        options: BTreeMap<String, String>,
        credentials: BTreeMap<String, String>,
        key_ready: bool,
    },
    DirectS3Route {
        route: crate::direct_s3_processor_route::DirectS3RouteConfig,
        key_ready: bool,
    },
    Other,
}

fn scope_for_transform_backend(backend: &str) -> &'static str {
    if backend == "wps" {
        "wps_storage_transforms"
    } else {
        "storage_transforms"
    }
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path
        .parent()
        .context("atomic json target requires parent directory")?;
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    tmp.as_file().sync_all()?;
    let mut attempt = 0u32;
    loop {
        match tmp.persist(path) {
            Ok(_) => return Ok(()),
            Err(e) => {
                let transient = matches!(e.error.raw_os_error(), Some(5 | 32 | 33))
                    || e.error.kind() == std::io::ErrorKind::PermissionDenied;
                if transient && attempt < 5 {
                    attempt += 1;
                    tmp = e.file;
                    std::thread::sleep(std::time::Duration::from_millis(20 * u64::from(attempt)));
                    continue;
                }
                return Err(anyhow::anyhow!("atomic persist {}: {}", path.display(), e.error));
            }
        }
    }
}

fn with_levels(mut policy: Policy, levels: wps365_sdk::transform::WriteLevels) -> Result<Policy> {
    policy.levels = levels;
    policy.checked().map_err(|e| anyhow::anyhow!("invalid compression levels: {e}"))
}

fn policy_with_revision(policy: &Policy, revision: u64) -> Result<Policy> {
    policy.materialize_owner_revision(revision).map_err(|e|anyhow::anyhow!("materialize processor policy revision: {e}"))
}

fn extract_string_map(val: Option<&serde_json::Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn inspect_storage_binding(
    state_canon: &Path,
    state_exists: bool,
    storage: Option<&Path>,
) -> Result<StorageBinding> {
    let Some(storage_path) = storage else {
        return Ok(StorageBinding::None);
    };
    let meta = fs::symlink_metadata(storage_path)
        .with_context(|| format!("read storage configuration {}", storage_path.display()))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 1024 * 1024,
        "storage configuration must be an ordinary file <= 1 MiB: {}",
        storage_path.display()
    );
    let raw = fs::read(storage_path)
        .with_context(|| format!("read storage configuration {}", storage_path.display()))?;
    let json_bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let doc: serde_json::Value = serde_json::from_slice(json_bytes)
        .with_context(|| format!("parse storage configuration {}", storage_path.display()))?;
    let backend = doc
        .get("backend")
        .and_then(|v| v.as_str())
        .context("storage configuration missing backend field")?
        .trim()
        .to_ascii_lowercase();
    match backend.as_str() {
        "wps" | "onedrive" | "google-drive" | "webdav" | "ftp" | "ftps" | "sftp" => {
            let options = extract_string_map(doc.get("options"));
            let credentials = extract_string_map(doc.get("credentials"));
            let available = |key: &str, optional: bool| {
                match credentials.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    Some(name) => !name.starts_with("CLOUDSYNC_UI_STORAGE_")
                        && std::env::var_os(name).is_some_and(|value| !value.is_empty()),
                    None => optional || options.get(key).is_some_and(|value| !value.is_empty()),
                }
            };
            let key_ready = available("transform_crypt_password", false) && available("transform_crypt_password2", true);
            Ok(StorageBinding::TransformConfig {
                backend,
                path: storage_path.to_path_buf(),
                doc,
                options,
                credentials,
                key_ready,
            })
        }
        "s3" => {
            if state_exists {
                if let Some(route) =
                    crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(
                        state_canon,
                    )?
                {
                    let key_ready = route.key_params.is_some();
                    return Ok(StorageBinding::DirectS3Route { route, key_ready });
                }
            }
            let options = extract_string_map(doc.get("options"));
            let credentials = extract_string_map(doc.get("credentials"));
            let available = |key: &str, optional: bool| {
                match credentials.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    Some(name) => !name.starts_with("CLOUDSYNC_UI_STORAGE_")
                        && std::env::var_os(name).is_some_and(|value| !value.is_empty()),
                    None => optional || options.get(key).is_some_and(|value| !value.is_empty()),
                }
            };
            let key_ready = available("transform_crypt_password", false) && available("transform_crypt_password2", true);
            Ok(StorageBinding::TransformConfig {
                backend,
                path: storage_path.to_path_buf(),
                doc,
                options,
                credentials,
                key_ready,
            })
        }
        _ => Ok(StorageBinding::Other),
    }
}

fn wps_write_levels(options:&BTreeMap<String,String>, compression:PCompression) -> Result<wps365_sdk::transform::WriteLevels> {
    use wps365_sdk::transform::WriteLevels;
    let mut levels = WriteLevels::default();
    if let Some(value) = options.get("transform_compress_level").map(|v|v.trim()).filter(|v| !v.is_empty() && *v != "-1") {
        levels.default = value.parse()?;
        ensure!(wps365_sdk::transform::valid_compression_level(compression.mode(), levels.default.into()), "invalid WPS compression level");
    }
    if let Some(raw) = options.get("transform_write_levels") {
        return WriteLevels::from_json(raw);
    }
    Ok(levels)
}

fn seed_policy_from_wps_options(
    binding: Binding,
    options: &BTreeMap<String, String>,
) -> Result<(Policy, bool)> {
    use wps365_sdk::transform::{CompressModeV2, TransformPolicyV2, TransformRuleKindV2};
    let encrypt = match options
        .get("transform_encrypt")
        .map(|v| v.trim().to_ascii_lowercase())
    {
        None => false,
        Some(v) if matches!(v.as_str(), "true" | "1" | "yes" | "on") => true,
        Some(v) if matches!(v.as_str(), "false" | "0" | "no" | "off" | "") => false,
        Some(other) => {
            anyhow::bail!("WPS option transform_encrypt must be true or false, got {other:?}")
        }
    };
    let compress = match options
        .get("transform_compress")
        .map(|v| v.trim().to_ascii_lowercase())
    {
        None => PCompression::Off,
        Some(v) if matches!(v.as_str(), "" | "off" | "false" | "0" | "no") => PCompression::Off,
        Some(v) if matches!(v.as_str(), "gzip" | "true" | "on" | "yes" | "1") => PCompression::Gzip,
        Some(v) if v == "zstd" => PCompression::Zstd,
        Some(other) => {
            anyhow::bail!("WPS option transform_compress must be off, gzip, or zstd, got {other:?}")
        }
    };
    let wps_rules =
        TransformPolicyV2::parse_rules_json(options.get("transform_rules").map(String::as_str))?;
    let mut rules: Vec<Rule> = wps_rules
        .into_iter()
        .map(|r| Rule {
            kind: match r.kind {
                TransformRuleKindV2::Directory => Kind::Directory,
                TransformRuleKindV2::File => Kind::File,
            },
            path: r.path,
            patch: Patch {
                content_crypt: r.patch.encrypt,
                name: None,
                compress: r.patch.compress.map(|c| match c {
                    CompressModeV2::Off => PCompression::Off,
                    CompressModeV2::Gzip => PCompression::Gzip,
                    CompressModeV2::Zstd => PCompression::Zstd,
                }),
                pack: None,
                self_preview: None,
            },
        })
        .collect();
    let levels = wps_write_levels(options, compress)?;
    let mut known: BTreeSet<_> = rules.iter().map(|r| (r.kind, r.path.to_lowercase())).collect();
    for (kind, entries) in [(Kind::File, &levels.files), (Kind::Directory, &levels.directories)] {
        for path in entries.keys() {
            if known.insert((kind, path.clone())) {
                rules.push(Rule { kind, path:path.clone(), patch:Patch::default() });
            }
        }
    }
    let has_saved = !levels.is_empty() || options.contains_key("transform_encrypt")
        || options.contains_key("transform_compress")
        || !rules.is_empty();
    let default = Effective {
        content_crypt: encrypt,
        name: NameMode::Plain,
        compress,
        pack: false,
        self_preview: false,
    };
    let policy = Policy::new(binding, default, rules)
        .map_err(|e| anyhow::anyhow!("seed WPS processor policy: {e}"))?;
    Ok((with_levels(policy, levels)?, has_saved))
}

fn save_storage_transforms(
    _state: &Path,
    storage_path: &Path,
    original_doc: &serde_json::Value,
    options: &BTreeMap<String, String>,
    credentials: &BTreeMap<String, String>,
    policy: &Policy,
) -> Result<()> {
    use wps365_sdk::transform::{
        CompressModeV2, TransformPathRuleV2, TransformPolicyV2, TransformRuleKindV2,
        TransformRulePatchV2,
    };
    let def = policy.default_effective();
    let mut wps_rules: Vec<TransformPathRuleV2> = Vec::new();
    for r in policy.rules() {
        let patch = TransformRulePatchV2 {
            encrypt: r.patch.content_crypt,
            compress: r.patch.compress.map(|c| match c {
                PCompression::Off => CompressModeV2::Off,
                PCompression::Gzip => CompressModeV2::Gzip,
                PCompression::Zstd => CompressModeV2::Zstd,
            }),
        };
        if !patch.is_empty() {
            wps_rules.push(TransformPathRuleV2 {
                kind: match r.kind {
                    Kind::Directory => TransformRuleKindV2::Directory,
                    Kind::File => TransformRuleKindV2::File,
                },
                path: r.path.clone(),
                patch,
            });
        }
    }

    // Preserve the original strength in the legacy workspace fingerprint.
    // Only an unbound Zstd workspace can switch to a narrower algorithm.
    let encoded_levels = serde_json::to_string(&policy.levels)?;
    let mut updated_options = options.clone();
    let reset_legacy = options.get("transform_compress").is_some_and(|v| v.trim().eq_ignore_ascii_case("zstd"))
        && options.get("transform_compress_level").and_then(|v| v.trim().parse::<u32>().ok()).is_some_and(|level|
            wps365_sdk::transform::valid_compression_level(CompressModeV2::Zstd, level)
            && !wps365_sdk::transform::valid_compression_level(def.compress.mode(), level));
    if reset_legacy {
        updated_options.remove("transform_compress_level");
    }
    updated_options.insert("transform_write_levels".into(), encoded_levels.clone());
    updated_options.insert(
        "transform_encrypt".into(),
        if def.content_crypt { "true" } else { "false" }.into(),
    );
    updated_options.insert(
        "transform_compress".into(),
        compression_str(def.compress).into(),
    );
    if wps_rules.is_empty() {
        updated_options.remove("transform_rules");
    } else {
        updated_options.insert("transform_rules".into(), serde_json::to_string(&wps_rules)?);
    }

    // Validate the resulting WPS transform configuration with TransformPolicyV2.
    // Handle credential env-var bindings gracefully when the short-lived CLI process
    // does not have the daemon's env var exported, while still rejecting configs
    // that request encryption with no password source configured at all.
    let mut validate_opts = updated_options.clone();
    let mut validate_creds = BTreeMap::new();
    for cred_key in ["transform_crypt_password", "transform_crypt_password2"] {
        if let Some(env_name) = credentials
            .get(cred_key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
        {
            if std::env::var(env_name).ok().is_some_and(|v| !v.is_empty()) {
                validate_creds.insert(cred_key.to_owned(), env_name.to_owned());
            } else if cred_key == "transform_crypt_password" {
                validate_opts.insert(cred_key.to_owned(), "configured-via-credential-env".into());
            }
        }
    }
    let next = TransformPolicyV2::from_options(&validate_opts, &validate_creds)?;
    ensure!(!wps_original_tracking(options) || !next.any_active(), "WPS original recovery requires untransformed content");
    // Preprocessors are dynamically editable on existing workspaces across all
    // storage drivers; per-file codec tracking + magic-byte auto-decode keep
    // previously stored files readable.

    // Preserve all other keys and credentials in the storage JSON untouched.
    let mut doc = original_doc.clone();
    let root_obj = doc
        .as_object_mut()
        .context("WPS storage configuration must be a JSON object")?;
    if !root_obj.contains_key("options") || !root_obj["options"].is_object() {
        root_obj.insert("options".into(), serde_json::Value::Object(serde_json::Map::new()));
    }
    let opts_obj = root_obj["options"]
        .as_object_mut()
        .context("WPS storage configuration options must be a JSON object")?;
    opts_obj.insert("transform_write_levels".into(), serde_json::Value::String(encoded_levels));
    if reset_legacy {
        opts_obj.remove("transform_compress_level");
    }
    opts_obj.insert(
        "transform_encrypt".into(),
        serde_json::Value::String(if def.content_crypt { "true" } else { "false" }.into()),
    );
    opts_obj.insert(
        "transform_compress".into(),
        serde_json::Value::String(compression_str(def.compress).into()),
    );
    if wps_rules.is_empty() {
        opts_obj.remove("transform_rules");
    } else {
        opts_obj.insert(
            "transform_rules".into(),
            serde_json::Value::String(serde_json::to_string(&wps_rules)?),
        );
    }
    atomic_write_json(storage_path, &doc)
}

/// Read-only physical policy scope, with the exact same native qualification
/// as sync startup. A Binding is an identity projection, not write authority.
fn qualified_workspace_policy_binding(root:&Path,state:&Path)->Result<(PathBuf,Binding)>{
    let (root,id)=validate_ordinary_workspace_root(root)?;
    let (state,state_id,exists)=validate_ordinary_state_dir(&root,state,false)?;
    ensure!(exists,"workspace state missing during policy owner load");
    let binding=Binding::new("cloudsync-workspace",&state_id,&id)
        .map_err(|_|anyhow::anyhow!("invalid workspace policy binding"))?;
    Ok((state,binding))
}
/// Obtain the current existing physical workspace policy binding without
/// creating state or changing a policy. Useful for exact local fixtures and
/// consumers validating a proposed policy, never as a mutation permit.
pub fn workspace_explorer_policy_binding(root:&Path,state:&Path)->Result<Binding>{
    qualified_workspace_policy_binding(root,state).map(|(_,binding)|binding)
}
/// Sync startup already holds the actual Workspace owner. Import only its
/// qualified legacy policy; do not turn a lost/corrupt state into policy off.
pub(crate) fn load_workspace_policy_for_bound_owner(root:&Path,state:&Path)->Result<Option<crate::workspace_policy_state::ExplorerProcessorPolicyConfig>>{
    let (state,binding)=qualified_workspace_policy_binding(root,state)?;
    Ok(crate::workspace_policy_state::load_pair_for_owner(&state,&binding)?.0)
}
fn load_workspace_explorer_state_with_storage(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    create_state_if_missing: bool,
) -> Result<(PathBuf, PathBuf, StorageBinding, Binding, Policy, u64, LargeFileSplitPolicyV2, bool)> {
    let (root_canon, root_id) = validate_ordinary_workspace_root(workspace_root)?;
    let (state_canon, state_id, state_exists) =
        validate_ordinary_state_dir(&root_canon, state_dir, create_state_if_missing)?;
    let storage_binding = inspect_storage_binding(&state_canon, state_exists, storage)?;

    if let StorageBinding::DirectS3Route { ref route, .. } = storage_binding {
        // A packed route has its own selection/catalog epoch Binding. The
        // checksum mode's sole authority is the ordinary physical workspace
        // policy bundle, not that route's JSON or a route-epoch-bound copy.
        let ctrl_gen = if state_exists {
            #[cfg(windows)] {
                let w=crate::model::Workspace::open_shared(&root_canon,&state_canon)?;
                let (_,authority)=qualified_workspace_policy_binding(&w.root,&w.state)?;
                let (cfg,stored_split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&authority)?;
                let cfg=cfg.context("Direct route has no actual workspace processor policy; migration required")?;
                let stored_split=stored_split.context("Direct route has no actual workspace split policy; migration required")?;
                ensure!(cfg.policy.same_projected_policy(&route.policy)&&stored_split.same_projected_policy(&route.split),"Direct route complete policy projection differs from durable policy; HOLD");
                w.verify()?;cfg.control_generation
            }
            #[cfg(not(windows))] {anyhow::bail!("Direct route processor policy observation is unavailable")}
        } else {anyhow::bail!("Direct route has no actual workspace state authority")};
        let binding = route.binding.clone();
        let policy = route.policy.clone();
        let split = route.split.clone();
        return Ok((
            root_canon,
            state_canon,
            storage_binding,
            binding,
            policy,
            ctrl_gen,
            split,
            true,
        ));
    }

    let default_binding = Binding::new("cloudsync-workspace", &state_id, &root_id)
        .map_err(|_| anyhow::anyhow!("invalid workspace policy binding"))?;

    let mut wps_seeded_saved = false;
    let (existing_explorer, existing_split) = if state_exists {
        crate::workspace_policy_state::load_pair_for_owner(&state_canon,&default_binding)?
    } else { (None,None) };
    let (binding, policy, ctrl_gen) = match existing_explorer {
        Some(mut cfg) => {
            // Older Explorer snapshots had no strength field. Import a custom
            // legacy level before the first desktop edit to avoid resetting it.
            if let StorageBinding::TransformConfig { options, .. } = &storage_binding {
                if cfg.policy.levels.is_empty() && !options.contains_key("transform_write_levels") {
                    let levels = wps_write_levels(options, cfg.policy.default_effective().compress)?;
                    cfg.policy = with_levels(cfg.policy, levels)?;
                }
            }
            (cfg.policy.binding().clone(), cfg.policy, cfg.control_generation)
        },
        None => match &storage_binding {
            StorageBinding::TransformConfig { options, .. } => {
                let (p, has_saved) = seed_policy_from_wps_options(default_binding.clone(), options)?;
                wps_seeded_saved = has_saved;
                (default_binding, p, 0)
            }
            _ => {
                let p = Policy::new(default_binding.clone(), Effective::default(), vec![])
                    .map_err(|e| anyhow::anyhow!("init explorer policy: {e}"))?;
                (default_binding, p, 0)
            }
        },
    };

    let split = if let Some(sp)=existing_split {
        ensure!(sp.binding() == &binding, "explorer split policy binding mismatch");sp
    } else { LargeFileSplitPolicyV2::off(binding.clone()) };
    Ok((
        root_canon,
        state_canon,
        storage_binding,
        binding,
        policy,
        ctrl_gen,
        split,
        wps_seeded_saved,
    ))
}

fn wps_original_tracking(options: &BTreeMap<String,String>) -> bool {
    ["track_original_recovery", "restore_returned_original"].iter()
        .any(|key| options.get(*key).is_some_and(|value| value != "false"))
}

// Apply the same dynamic capability model to inspection and edit responses.
fn workspace_capabilities(mut snapshot: serde_json::Value, _state: &Path, tracking: bool) -> Result<serde_json::Value> {
    if matches!(
        snapshot["execution_scope"].as_str(),
        Some("wps_storage_transforms" | "storage_transforms")
    ) {
        snapshot["format_bound"] = false.into();
        snapshot["format_editable"] = (!tracking).into();
        snapshot["compression_level_editable"] = (!tracking).into();
        snapshot["format_limit_reason"] = (if tracking { "wps-original-recovery" } else { "" }).into();
        if snapshot["execution_scope"].as_str() == Some("wps_storage_transforms") && tracking {
            if let Some(pack_obj) = snapshot.get_mut("ordinary_data_pack").and_then(|v| v.as_object_mut()) {
                pack_obj.insert("read_qualified".into(), false.into());
                pack_obj.insert("hydrate_qualified".into(), false.into());
                pack_obj.insert("writer_qualified".into(), false.into());
                pack_obj.insert("gc_qualified".into(), false.into());
            }
        }
    }
    Ok(snapshot)
}

// The storage-independent API also supports offline drafts. Desktop IPC
// offers only changes an attached execution route can actually apply.
#[derive(Clone, Copy)]
pub(crate) struct DesktopEdit {
    pub wps_key_ready: Option<bool>,
}

fn unsupported_wps_rules(policy: &Policy) -> Vec<(&str, Kind, Option<bool>, Option<bool>)> {
    policy.rules().iter().filter(|r| r.patch.pack.is_some() || r.patch.self_preview.is_some())
        .map(|r| (r.path.as_str(), r.kind, r.patch.pack, r.patch.self_preview)).collect()
}

fn validate_desktop_edit(
    desktop: DesktopEdit, storage: &StorageBinding, current: &Policy, next: &Policy,
    split: &LargeFileSplitPolicyV2, next_split: &LargeFileSplitPolicyV2,
) -> Result<()> {
    let old = current.default_effective();
    let new = next.default_effective();
    let needs_key = new.content_crypt || next.rules().iter().any(|rule| rule.patch.content_crypt == Some(true));
    match storage {
        StorageBinding::None | StorageBinding::Other => anyhow::bail!("processor configuration-only backend"),
        StorageBinding::DirectS3Route { key_ready, .. } => {
            ensure!(*key_ready || !(needs_key || new.self_preview ||
                next.rules().iter().any(|rule| rule.patch.self_preview == Some(true))), "processor key unavailable");
        }
        StorageBinding::TransformConfig { backend, credentials, options, key_ready, .. } => {
            ensure!(backend != "wps" || !wps_original_tracking(options), "WPS original recovery requires untransformed content");
            let pack_rules_changed = current.rules().iter().filter(|r| r.patch.pack.is_some())
                .map(|r| (r.path.as_str(), r.kind, r.patch.pack))
                .collect::<Vec<_>>()
                != next.rules().iter().filter(|r| r.patch.pack.is_some())
                .map(|r| (r.path.as_str(), r.kind, r.patch.pack))
                .collect::<Vec<_>>();
            if backend == "wps" && (old.pack != new.pack || pack_rules_changed) {
                crate::wps::remote_data_pack::require_ordinary_writer_qualified()?;
            }
            ensure!(old.pack == new.pack && old.self_preview == new.self_preview &&
                unsupported_wps_rules(current) == unsupported_wps_rules(next) &&
                split.default_setting() == next_split.default_setting() && split.rules() == next_split.rules(),
                "unsupported storage processor change");
            if needs_key {
                // A DPAPI key is resolved by the desktop, never by the
                // resident IPC environment. A hint cannot supply a missing
                // credential source or override a malformed/aliased binding.
                let mut managed = false;
                for key in ["transform_crypt_password", "transform_crypt_password2"] {
                    let Some(name) = credentials.get(key).filter(|s| !s.is_empty()) else {continue};
                    ensure!(!name.contains(['=', '\0']) && name.trim() == name &&
                        !credentials.iter().any(|(other, reference)| other != key && reference.eq_ignore_ascii_case(name)),
                        "invalid transform_crypt_password reference");
                    if let Some(suffix) = name.strip_prefix("CLOUDSYNC_UI_STORAGE_") {
                        ensure!(suffix.len() == 32 && suffix.bytes().all(|c| c.is_ascii_hexdigit()),
                            "invalid transform_crypt_password reference");
                        managed = true;
                    } else {
                        ensure!(std::env::var_os(name).is_some_and(|value| !value.is_empty()),
                            "WPS transform_crypt_password unavailable");
                    }
                }
                let has_source = credentials.get("transform_crypt_password").is_some_and(|s| !s.is_empty())
                    || options.get("transform_crypt_password").is_some_and(|s| !s.is_empty());
                ensure!(has_source && desktop.wps_key_ready.unwrap_or(*key_ready) && (*key_ready || managed),
                    "WPS transform_crypt_password unavailable");
            }
            if old.compress == PCompression::Off && new.compress == PCompression::Off {
                ensure!(current.levels.default == next.levels.default, "compression level requires active compression");
            }
            for (entries, prior) in [(&next.levels.files, &current.levels.files),
                                     (&next.levels.directories, &current.levels.directories)] {
                for (path, level) in entries {
                    if prior.get(path) != Some(level) {
                        let effective = next.resolve(next.binding(),path,true,true)
                            .map_err(|_| anyhow::anyhow!("cannot resolve compression level"))?;
                        ensure!(effective.compress != PCompression::Off, "compression level requires active compression");
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn initial_ordinary_policy_draft(binding:Binding,config:&crate::remote_store::Config)->Result<(Policy,bool)>{
    // Ordinary Drive admission already validates these logical transforms.
    // Do not seed unknown pack/split/filename settings from an unrelated mode.
    ensure!(config.options.keys().filter(|k|k.starts_with("transform_")).all(|k|matches!(k.as_str(),"transform_encrypt"|"transform_compress"|"transform_compress_level"|"transform_rules"|"transform_write_levels"|"transform_crypt_password"|"transform_crypt_password2")),"unqualified ordinary initial transform fields");
    let available=|key:&str,optional:bool|match config.credentials.get(key).map(|s|s.trim()).filter(|s|!s.is_empty()){
        Some(name)=>!name.starts_with("CLOUDSYNC_UI_STORAGE_")&&std::env::var_os(name).is_some_and(|v|!v.is_empty()),
        None=>optional||config.options.get(key).is_some_and(|v|!v.is_empty()),
    };
    let key_ready=available("transform_crypt_password",false)&&available("transform_crypt_password2",true);
    let (draft,_)=seed_policy_from_wps_options(binding,&config.options)?;
    ensure!(draft.revision()==0&&!draft.history_enabled()&&draft.recycle_enabled().is_none(),"initial policy draft unexpectedly enabled");
    let policy=draft.materialize_owner_revision(1).map_err(|e|anyhow::anyhow!("initial policy revision: {e}"))?;
    Ok((policy,key_ready))
}

#[cfg(windows)]
pub(crate) fn verify_pristine_fresh_checksum_policy(tx:&rusqlite::Transaction<'_>,w:&crate::model::Workspace,config:&crate::remote_store::Config,seed:crate::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;
    ensure!(state==w.state&&config.cloudsync_checksum_compatibility_seed==Some(seed),"fresh checksum owner/seed differs");
    let (policy,key_ready)=initial_ordinary_policy_draft(binding,config)?;
    crate::workspace_policy_state::verify_pristine_fresh_checksum_bundle(tx,w,&policy,key_ready,seed)
}
/// Actual fresh family owner only; config seed is never read by the runtime
/// policy writer or applied on registered restart.
#[cfg(windows)]
pub(crate) fn seed_fresh_checksum_policy(tx:&rusqlite::Transaction<'_>,w:&crate::model::Workspace,config:&crate::remote_store::Config,seed:crate::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;
    ensure!(state==w.state&&config.cloudsync_checksum_compatibility_seed==Some(seed),"fresh checksum owner/seed differs");
    config.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync)?;
    let (policy,key_ready)=initial_ordinary_policy_draft(binding,config)?;
    crate::workspace_policy_state::seed_fresh_checksum_bundle(tx,w,policy,key_ready,seed)
}
/// Explicit generation-zero initial ordinary policy metadata. No external
/// configuration rewrite, no history/recycle activation or group mutation.
#[cfg(windows)]
pub(crate) fn initialize_owned_ordinary_policy(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str)->Result<serde_json::Value>{
    verified.verify_workspace(w,config)?;config.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync)?;
    ensure!(authenticated_scope.len()==64&&crate::model::valid_hash(authenticated_scope),"actual authenticated scope unavailable");
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;ensure!(state==w.state,"actual initial policy state differs");
    let (old,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;ensure!(old.is_none()&&split.is_none(),"initial policy already exists; refresh generation");
    let (policy,key_ready)=initial_ordinary_policy_draft(binding,config)?;
    crate::external_config_edit_native::publish_owned_initial_policy_metadata(storage,w,verified,config,authenticated_scope,policy,key_ready)?;
    Ok(serde_json::json!({"expected_control_generation":1,"expected_revision":1,"expected_split_revision":0}))
}

/// Current owner configuration and policy correlation for an explicit
/// readiness probe. It deliberately creates neither policy nor journal rows.
/// Gate must independently prove actual scoped local roots and transport and
/// bind these bytes to its opaque native readiness before a probe is armed.
#[cfg(windows)]
pub(crate) fn qualification_current_owner_seal(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand)->Result<[u8;32]>{
    command.validate_wire()?;
    ensure!(matches!(&command.edit,crate::owner_control_ipc::PolicyEditWire::Qualification{..}),"explicit qualification command required");
    qualification_owner_revision_seal(w,verified,storage,config,authenticated_scope,(command.expected_control_generation,command.expected_revision,command.expected_split_revision))
}
/// Read-only owner readiness correlation, also usable for a queued UI Observe.
/// A good seal is not a token, qualification or permission to perform a probe.
#[cfg(windows)]
pub(crate) struct OwnedManagementPolicySnapshot{
 policy:crate::workspace_policy_state::ExplorerProcessorPolicyConfig,
 split:Option<crate::large_file_chunk_policy::LargeFileSplitPolicyV2>,
 seal:[u8;32],
 authenticated_scope:String,
 config_seal:[u8;32],
}
#[cfg(windows)]
impl OwnedManagementPolicySnapshot{
 pub(crate) fn policy(&self)->&crate::workspace_policy_state::ExplorerProcessorPolicyConfig{&self.policy}
 pub(crate) fn split(&self)->Option<&crate::large_file_chunk_policy::LargeFileSplitPolicyV2>{self.split.as_ref()}
 pub(crate) fn revisions(&self)->(u64,u64,u64){(self.policy.control_generation,self.policy.policy.revision(),self.split.as_ref().map_or(0,|p|p.revision()))}
 pub(crate) fn seal(&self)->[u8;32]{self.seal}
 /// Derive only the exact next metadata-only owner generation from the
 /// already measured native config. The SQL CAS independently checks actual
 /// current old/new rows and physical owner; this seal grants no authority.
 pub(crate) fn resulting_policy_seal(&self,next:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig)->Result<[u8;32]>{
    ensure!(next.control_generation==self.policy.control_generation.checked_add(1).context("owner generation exhausted")?
        &&next.policy.binding()==self.policy.policy.binding()&&next.policy.revision()==self.policy.policy.revision()
        &&next.key_ready==self.policy.key_ready,"resulting metadata-only policy generation differs");
    let digest=crate::processor_policy::ManagedWriteRecipe::policy_digest(&next.policy).map_err(|e|anyhow::anyhow!("resulting policy digest: {e}"))?;
    ensure!(digest==next.policy_digest,"resulting full policy digest differs");
    owner_management_policy_seal(&self.authenticated_scope,next,self.revisions().2,self.config_seal)
 }
}
/// One qualified owner snapshot for an explicit control request or the active
/// management branch. It verifies full current policy digest and actual
/// native configuration, but cannot mint runtime admission or mutation.
#[cfg(windows)]
pub(crate) fn observe_owned_management_policy_snapshot(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str)->Result<OwnedManagementPolicySnapshot>{
    verified.verify_workspace_readonly(w,config)?;
    ensure!(crate::model::valid_hash(authenticated_scope),"actual authenticated scope unavailable");
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;ensure!(state==w.state,"qualification state differs");
    let (policy,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
    let policy=policy.context("qualification requires existing positive owner policy")?;
    let config_seal=crate::external_config_edit_native::observe_qualification_config_seal(storage,w,verified,config)?;
    let seal=owner_management_policy_seal(authenticated_scope,&policy,split.as_ref().map_or(0,|p|p.revision()),config_seal)?;
    Ok(OwnedManagementPolicySnapshot{policy,split,seal,authenticated_scope:authenticated_scope.to_owned(),config_seal})
}
/// Shared future-preference owner callback. The provider supplies the
/// authenticated live owner/config scope; no raw desktop path is a writer.
#[cfg(windows)]
pub(crate) fn service_owned_checksum_preference(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
 storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand)->crate::owner_control_ipc::PolicyResult{
    use crate::owner_control_ipc::{PolicyEditWire,PolicyResult};
    let observation=(||->Result<_>{
        command.validate_wire()?;w.require_exclusive_owner()?;
        let actual=observe_owned_management_policy_snapshot(w,verified,storage,config,authenticated_scope)?;
        ensure!(actual.revisions()==(command.expected_control_generation,command.expected_revision,command.expected_split_revision),"checksum preference scope or generation changed");
        let p=actual.policy();
        let editable=!p.policy.history_enabled()&&p.policy.recycle_enabled()!=Some(true)&&
            crate::workspace_policy_state::inspect_inactive_checksum_evidence(w,p,actual.split()).is_ok();
        Ok((actual,editable))
    })();
    let Ok((actual,editable))=observation else{return PolicyResult::HeldBeforeAttempt};
    let snapshot=|policy:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,split:Option<&LargeFileSplitPolicyV2>|{
        serde_json::json!({"expected_control_generation":policy.control_generation,"expected_revision":policy.policy.revision(),
         "expected_split_revision":split.map_or(0,|s|s.revision()),"split_checksum_compatibility":split.map(|s|s.checksum_compatibility()),
         "split_checksum_compatibility_editable":editable,"split_checksum_preference_only":true})
    };
    match &command.edit{
        PolicyEditWire::ObserveChecksumCompatibility=>PolicyResult::ChecksumCompatibilityObserved{snapshot:snapshot(actual.policy(),actual.split())},
        PolicyEditWire::SetChecksumCompatibility{requested} if editable=>{
            let check=||->Result<()>{ensure!(crate::external_config_edit_native::observe_qualification_config_seal(storage,w,verified,config)?==actual.config_seal,"actual config seal changed");Ok(())};
            match crate::workspace_policy_state::commit_inactive_checksum_preference(w,actual.policy(),actual.split(),*requested,check){
                Ok((policy,split))=>PolicyResult::Applied{snapshot:snapshot(&policy,Some(&split))},Err(_)=>PolicyResult::UnknownAfterAttempt
            }
        }
        _=>PolicyResult::HeldBeforeAttempt
    }
}

#[cfg(windows)]
fn owner_management_policy_seal(authenticated_scope:&str,policy:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,split_revision:u64,config_seal:[u8;32])->Result<[u8;32]>{
    let raw=serde_json::to_vec(&(authenticated_scope,&policy.policy_digest,policy.control_generation,policy.policy.revision(),split_revision,config_seal))?;
    let mut h=blake3::Hasher::new_derive_key("CloudSync qualification current owner seal v1");h.update(&raw);Ok(*h.finalize().as_bytes())
}
#[cfg(windows)]
pub(crate) fn qualification_owner_revision_seal(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str,revisions:(u64,u64,u64))->Result<[u8;32]>{
    ensure!(revisions.0>0&&revisions.1>0,"qualification requires a current positive owner policy");
    let snapshot=observe_owned_management_policy_snapshot(w,verified,storage,config,authenticated_scope)?;
    ensure!(snapshot.revisions()==revisions,"current owner generation changed; preview held");
    Ok(snapshot.seal())
}

/// Actual owner only, current provider advertisement is not qualification.
#[cfg(windows)]
pub(crate) fn observe_owned_remote_management_unqualified(w:&crate::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&crate::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand,
    native_recycle:cloudsync_base::remote_recycle::RecycleAdvertisement,native_history:cloudsync_base::remote_history::HistoryTransportAdvertisement,
)->Result<crate::owner_control_ipc::PolicyResult>{
    use crate::owner_control_ipc::{PolicyEditWire,HistoryEditWire,RecycleEditWire,PolicyResult};
    use cloudsync_base::{remote_history as h,remote_recycle as r};
    let history=matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe});
    ensure!(history||matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::Observe}),"only current observation connected");
    command.validate_wire()?;verified.verify_workspace_readonly(w,config)?;
    let scope=*blake3::Hash::from_hex(authenticated_scope)?.as_bytes();
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;ensure!(state==w.state,"actual policy state differs");
    let same_config=|current:&crate::remote_store::Config| current.processor_family==config.processor_family&&current.backend==config.backend&&current.restic_native_compression==config.restic_native_compression&&current.restic_repository_format==config.restic_repository_format&&current.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed&&current.options==config.options&&current.credentials==config.credentials;
    ensure!(same_config(&crate::remote_store::Config::read(storage)?),"storage configuration changed before observation");
    let (policy,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
    let generation=policy.as_ref().map_or(0,|p|p.control_generation);let revision=policy.as_ref().map_or(0,|p|p.policy.revision());let split_revision=split.as_ref().map_or(0,|p|p.revision());
    ensure!((generation,revision,split_revision)==(command.expected_control_generation,command.expected_revision,command.expected_split_revision),"current owner revision changed");
    // Only a genuinely absent qualified generation and valid native config
    // can offer an explicit seed. No new schema or mutation on Observe.
    let initial_policy_seed_supported=generation==0&&initial_ordinary_policy_draft(binding.clone(),config).is_ok()
        &&crate::external_config_edit_native::observe_qualification_config_seal(storage,w,verified,config).is_ok();

    let enabled=policy.as_ref().is_some_and(|p|p.policy.history_enabled());
    let limit=policy.as_ref().and_then(|p|p.policy.history_max_versions());
    let strategy=policy.as_ref().map_or_else(h::HistoryStrategy::default,|p|p.policy.history_strategy());
    let recent_seconds=policy.as_ref().map_or(3600,|p|p.policy.history_recent_delete_seconds());
    let recycle_enabled=policy.as_ref().and_then(|p|p.policy.recycle_enabled());
    let recycle_strategy=policy.as_ref().map_or_else(r::RecycleStrategy::default,|p|p.policy.recycle_strategy());
    let recycle_retention=policy.as_ref().map_or_else(r::RecycleRetention::default,|p|p.policy.recycle_retention());
    let delay=policy.as_ref().map_or(4,|p|p.policy.recycle_delete_delay_seconds());
    let hs=h::history_status(h::HistoryFamily::CloudSync,native_history.workspace_native_history,native_history.native_move,scope,None,enabled,limit,false);
    let rs=r::recycle_status_for_strategy(false,scope,native_recycle,None,None,recycle_strategy,recycle_enabled,r::RecycleViewOrigin::Unavailable);
    let recent=r::recent_reactivation_status(&hs,&rs);
    verified.verify_workspace_readonly(w,config)?;ensure!(same_config(&crate::remote_store::Config::read(storage)?),"storage configuration changed during observation");
    if history{Ok(PolicyResult::HistoryObserved{snapshot:serde_json::json!({"current":{"history_enabled":enabled,"history_max_versions":limit,"history_strategy":strategy,"history_recent_delete_seconds":recent_seconds},"status":hs,"recent_reactivation_status":recent,"native_history_protocol":native_history.native_history_protocol,"expected_control_generation":generation,"expected_revision":revision,"expected_split_revision":split_revision,"history_inventory_qualified":false,"initial_policy_seed_supported":initial_policy_seed_supported})})}
    else{Ok(PolicyResult::RecycleObserved{snapshot:serde_json::json!({"current":{"recycle_enabled":recycle_enabled,"recycle_strategy":recycle_strategy,"recycle_retention":recycle_retention,"recycle_delete_delay_seconds":delay},"status":rs,"recent_reactivation_status":recent,"history_recent_delete_seconds":recent_seconds,"expected_control_generation":generation,"expected_revision":revision,"expected_split_revision":split_revision,"recycle_inventory_qualified":false,"initial_policy_seed_supported":initial_policy_seed_supported})})}
}

fn save_workspace_explorer_state(
    desktop: Option<DesktopEdit>,
    root_canon: &Path,
    state_canon: &Path,
    storage_binding: StorageBinding,
    cur_v1: &Policy,
    cur_ctrl_gen: u64,
    cur_v2: &LargeFileSplitPolicyV2,
    expected_revision: u64,
    next_v1: Policy,
    expected_split_revision: u64,
    next_v2: LargeFileSplitPolicyV2,
    target: Option<&str>,
    badge_target: Option<&str>,
) -> Result<serde_json::Value> {
    ensure!(
        is_allowed_ordinary_state_layout(root_canon, state_canon),
        "workspace and state must be disjoint or use the reserved internal index directory"
    );
    ensure!(cur_v1.revision() == expected_revision, "processor policy revision conflict");
    ensure!(cur_v2.revision() == expected_split_revision, "split policy revision conflict");
    ensure!(
        next_v1.binding() == cur_v1.binding() && next_v2.binding() == cur_v2.binding(),
        "processor policy binding conflict"
    );

    if let Some(request) = desktop {
        validate_desktop_edit(request, &storage_binding, cur_v1, &next_v1, cur_v2, &next_v2)?;
    }
    // No provider-scoped, no-clobber native history move qualification is
    // wired yet. Desired false stays compatible; do not silently enable a
    // policy that would fall through to destructive ordinary overwrite.
    ensure!(!next_v1.history_enabled(),"remote history activation requires qualified native move and owned history root");
    // New recycle routes cannot be enabled/disabled through legacy generic
    // policy before live exact owner capability. Delay itself is metadata.
    ensure!(next_v1.recycle_enabled()==cur_v1.recycle_enabled()&&next_v1.recycle_strategy()==cur_v1.recycle_strategy()
       &&next_v1.recycle_retention()==cur_v1.recycle_retention(),"recycle policy requires qualified active owner capability");

    let policy_changed = cur_v1.default_effective() != next_v1.default_effective()
        || cur_v1.rules() != next_v1.rules()
        || cur_v1.levels != next_v1.levels
        || cur_v1.history_enabled()!=next_v1.history_enabled()
        || cur_v1.history_max_versions()!=next_v1.history_max_versions()
        || cur_v1.history_strategy()!=next_v1.history_strategy()||cur_v1.history_recent_delete_seconds()!=next_v1.history_recent_delete_seconds()
        ||cur_v1.recycle_enabled()!=next_v1.recycle_enabled()||cur_v1.recycle_strategy()!=next_v1.recycle_strategy()||cur_v1.recycle_retention()!=next_v1.recycle_retention()||cur_v1.recycle_delete_delay_seconds()!=next_v1.recycle_delete_delay_seconds();
    let next_v1_rev = if cur_v1.revision() == 0 || policy_changed {
        cur_v1
            .revision()
            .checked_add(1)
            .context("policy revision overflow")?
    } else {
        cur_v1.revision()
    };
    let mut saved_v1 = policy_with_revision(&next_v1, next_v1_rev)?;
    if matches!(&storage_binding, StorageBinding::DirectS3Route { .. }) && cur_v1.revision() > 0 {
        // An empty patch only supplies a level override. Keep content, scope,
        // split and every other processor decision subject to existing checks.
        let active = |r: &&Rule| r.patch != Patch::default();
        if !policy_changed {
            saved_v1.level_only_since = cur_v1.level_only_since;
        } else if cur_v1.levels != saved_v1.levels
            && cur_v1.default_effective() == saved_v1.default_effective()
            && cur_v1.history_enabled()==saved_v1.history_enabled()
            && cur_v1.history_max_versions()==saved_v1.history_max_versions()
            && cur_v1.history_strategy()==saved_v1.history_strategy()
            && cur_v1.history_recent_delete_seconds()==saved_v1.history_recent_delete_seconds()
            &&cur_v1.recycle_enabled()==saved_v1.recycle_enabled()&&cur_v1.recycle_strategy()==saved_v1.recycle_strategy()&&cur_v1.recycle_retention()==saved_v1.recycle_retention()&&cur_v1.recycle_delete_delay_seconds()==saved_v1.recycle_delete_delay_seconds()
            && cur_v1.rules().iter().filter(active).eq(saved_v1.rules().iter().filter(active))
        {
            saved_v1.level_only_since = Some(cur_v1.level_only_since.unwrap_or(cur_v1.revision()));
        }
    }
    let next_ctrl_gen = cur_ctrl_gen
        .checked_add(1)
        .context("control generation overflow")?;
    let policy_digest = ManagedWriteRecipe::policy_digest(&saved_v1)
        .map_err(|e| anyhow::anyhow!("compute policy digest: {e}"))?;

    let tracking = matches!(&storage_binding, StorageBinding::TransformConfig { backend, options, .. } if backend == "wps" && wps_original_tracking(options));
    let (execution_scope, key_ready) = match storage_binding {
        StorageBinding::TransformConfig {
            backend,
            path,
            doc,
            options,
            credentials,
            key_ready,
        } => {
            // The checked desktop observation is advisory. Do not persist a
            // false missing-key hint merely because IPC stripped the secret.
            let active_key = saved_v1.default_effective().content_crypt
                || saved_v1.rules().iter().any(|r| r.patch.content_crypt == Some(true));
            let key_ready = key_ready || (active_key &&
                desktop.and_then(|request| request.wps_key_ready) == Some(true));
            save_storage_transforms(state_canon, &path, &doc, &options, &credentials, &saved_v1)?;
            crate::workspace_policy_state::save_pair(state_canon,saved_v1.clone(),next_ctrl_gen,key_ready,Some(&next_v2))?;
            (scope_for_transform_backend(&backend), key_ready)
        }
        StorageBinding::DirectS3Route {
            mut route,
            key_ready,
        } => {
            // Preserve repo_id, owner_incarnation, remote_epoch, binding, destination_digest,
            // limits, key_params, and master_key_env in-place (avoid catalog owner mismatch).
            route.policy = saved_v1.clone();
            route.expected_policy_revision = saved_v1.revision();
            route.split = next_v2.clone();
            route.expected_split_revision = next_v2.revision();
            route.save_atomic(state_canon)?;
            crate::workspace_policy_state::save_pair(state_canon,saved_v1.clone(),next_ctrl_gen,key_ready,Some(&next_v2))?;
            ("direct_s3_pack_split_route", key_ready)
        }
        StorageBinding::None | StorageBinding::Other => {
            crate::workspace_policy_state::save_pair(state_canon,saved_v1.clone(),next_ctrl_gen,false,Some(&next_v2))?;
            ("workspace_policy_saved", false)
        }
    };

    crate::storage_transforms::touch_policy_reload(state_canon);
    #[cfg(windows)]
    if crate::cloud::owned_root(root_canon).unwrap_or(false) {
        if let Some(raw) = badge_target.or(target).map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok((rel, _)) = canonical_relative_rule_path_with_options(root_canon, raw, true) {
                if !rel.is_empty() {
                    if let Ok(full) = model_join_checked(root_canon, &rel) {
                        if let Ok(eff) = saved_v1.resolve(saved_v1.binding(), &rel, true, true) {
                            let split_on = next_v2
                                .resolve(next_v2.binding(), &rel)
                                .map(|s| !matches!(s, crate::large_file_chunk_policy::SplitSettingV2::Off))
                                .unwrap_or(false);
                            let mut mask = 0u32;
                            if eff.content_crypt { mask |= crate::storage_transforms::BADGE_CRYPT; }
                            if eff.compress != crate::processor_policy::Compression::Off { mask |= crate::storage_transforms::BADGE_COMPRESS; }
                            if eff.pack { mask |= crate::storage_transforms::BADGE_PACK; }
                            if eff.self_preview { mask |= crate::storage_transforms::BADGE_PREVIEW; }
                            if split_on { mask |= crate::storage_transforms::BADGE_SPLIT; }
                            let _ = crate::platform::processor_indicators(&full, mask);
                        }
                    }
                }
            }
        }
    }

    let snapshot = build_snapshot_json(
        "workspace_explorer",
        execution_scope,
        true,
        key_ready,
        &saved_v1,
        &policy_digest,
        next_ctrl_gen,
        &next_v2,
        0,
        root_canon,
        target,
    )?;
    workspace_capabilities(snapshot, state_canon, tracking)
}

pub fn workspace_explorer_policy_get(
    workspace_root: &Path,
    state_dir: &Path,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    workspace_explorer_policy_get_with_storage(workspace_root, state_dir, None, target)
}

pub fn workspace_explorer_policy_get_with_storage(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let (root_canon, state_canon, storage_binding, _, policy, ctrl_gen, split, wps_seeded_saved) =
        load_workspace_explorer_state_with_storage(workspace_root, state_dir, storage, false)?;
    let digest = ManagedWriteRecipe::policy_digest(&policy)
        .map_err(|e| anyhow::anyhow!("compute policy digest: {e}"))?;
    let tracking = matches!(&storage_binding, StorageBinding::TransformConfig { backend, options, .. } if backend == "wps" && wps_original_tracking(options));
    let (execution_scope, saved, key_ready) = match storage_binding {
        StorageBinding::TransformConfig { backend, key_ready, .. } => (
            scope_for_transform_backend(&backend),
            ctrl_gen > 0 || split.revision() > 0 || wps_seeded_saved,
            key_ready,
        ),
        StorageBinding::DirectS3Route { key_ready, .. } => {
            ("direct_s3_pack_split_route", true, key_ready)
        }
        StorageBinding::None | StorageBinding::Other => {
            let is_saved = ctrl_gen > 0 || split.revision() > 0;
            (
                if is_saved {
                    "workspace_policy_saved"
                } else {
                    "ordinary_configuration_preview_only"
                },
                is_saved,
                false,
            )
        }
    };
    let snapshot = build_snapshot_json(
        "workspace_explorer",
        execution_scope,
        saved,
        key_ready,
        &policy,
        &digest,
        ctrl_gen,
        &split,
        0,
        &root_canon,
        target,
    )?;
    workspace_capabilities(snapshot, &state_canon, tracking)
}

pub fn workspace_explorer_policy_set_rule(
    workspace_root: &Path,
    state_dir: &Path,
    edit: ProcessorRuleEditInput,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    workspace_explorer_policy_set_rule_with_storage(
        workspace_root,
        state_dir,
        None,
        edit,
        TriBoolChoice::Inherit,
        target,
    )
}

pub fn workspace_explorer_policy_set_rule_with_storage(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    edit: ProcessorRuleEditInput,
    pack: TriBoolChoice,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    desktop_set_rule(workspace_root, state_dir, storage, edit, pack, target, None)
}

pub(crate) fn desktop_set_rule(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    edit: ProcessorRuleEditInput,
    pack: TriBoolChoice,
    target: Option<&str>,
    desktop: Option<DesktopEdit>,
) -> Result<serde_json::Value> {
    let (root_canon, state_canon, storage_binding, binding, cur_v1, cur_ctrl_gen, cur_v2, _) =
        load_workspace_explorer_state_with_storage(workspace_root, state_dir, storage, true)?;
    let (relative, _) = canonical_relative_rule_path_with_options(&root_canon, &edit.path, true)?;
    ensure!(!relative.is_empty() && !crate::exclusions::Rules::read(&state_canon)?.excludes(&relative)
        && crate::allow_roots::LocalPolicyStore::permits_rule(&state_canon, &relative)
            .map_err(|_| anyhow::anyhow!("cannot verify selective sync scope"))?
        && (!matches!(&storage_binding, StorageBinding::TransformConfig { backend, .. } if backend == "wps")
            || crate::wps::sync::permits_processor_rule(&state_canon, &relative)?),
        "processor target is excluded or outside the synchronization scope");
    let (next_v1, next_v2) = upsert_rules_with_pack_options(
        &binding,
        &cur_v1,
        &cur_v2,
        &root_canon,
        &edit,
        pack,
        true,
    )?;
    #[cfg(windows)]
    let (badge_v1, badge_v2) = (next_v1.clone(), next_v2.clone());
    let saved = save_workspace_explorer_state(
        desktop,
        &root_canon,
        &state_canon,
        storage_binding,
        &cur_v1,
        cur_ctrl_gen,
        &cur_v2,
        edit.expected_revision,
        next_v1,
        edit.expected_split_revision,
        next_v2,
        target,
        Some(relative.as_str()),
    )?;
    if edit.kind == Kind::File {
        crate::storage_transforms::PreprocessorReconcileQueue::enqueue_file_debounced(
            &state_canon,
            &relative,
            crate::storage_transforms::FILE_REUPLOAD_DEBOUNCE_SECS,
        )?;
    } else {
        #[cfg(windows)]
        refresh_immediate_policy_badges(&root_canon, &state_canon, &binding, &badge_v1, &badge_v2, Some(&relative));
    }
    Ok(saved)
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
    workspace_explorer_policy_remove_rule_with_storage(
        workspace_root,
        state_dir,
        None,
        expected_revision,
        expected_split_revision,
        kind,
        path,
        target,
    )
}

pub fn workspace_explorer_policy_remove_rule_with_storage(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    expected_revision: u64,
    expected_split_revision: u64,
    kind: Kind,
    path: &str,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    desktop_remove_rule(workspace_root, state_dir, storage, expected_revision, expected_split_revision, kind, path, target, None)
}

pub(crate) fn desktop_remove_rule(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    expected_revision: u64,
    expected_split_revision: u64,
    kind: Kind,
    path: &str,
    target: Option<&str>,
    desktop: Option<DesktopEdit>,
) -> Result<serde_json::Value> {
    let (root_canon, state_canon, storage_binding, binding, cur_v1, cur_ctrl_gen, cur_v2, _) =
        load_workspace_explorer_state_with_storage(workspace_root, state_dir, storage, true)?;
    let (next_v1, next_v2) = remove_rule_pair_options(
        &binding,
        &cur_v1,
        &cur_v2,
        &root_canon,
        expected_revision,
        expected_split_revision,
        kind,
        path,
        true,
    )?;
    #[cfg(windows)]
    let (badge_v1, badge_v2) = (next_v1.clone(), next_v2.clone());
    let saved = save_workspace_explorer_state(
        desktop,
        &root_canon,
        &state_canon,
        storage_binding,
        &cur_v1,
        cur_ctrl_gen,
        &cur_v2,
        expected_revision,
        next_v1,
        expected_split_revision,
        next_v2,
        target,
        Some(path),
    )?;
    if kind == Kind::File {
        let rel = canonical_relative_rule_path_with_options(&root_canon, path, true)
            .map(|(r, _)| r)
            .unwrap_or_else(|_| path.replace('\\', "/"));
        crate::storage_transforms::PreprocessorReconcileQueue::enqueue_file_debounced(
            &state_canon,
            &rel,
            crate::storage_transforms::FILE_REUPLOAD_DEBOUNCE_SECS,
        )?;
    } else {
        #[cfg(windows)]
        refresh_immediate_policy_badges(&root_canon, &state_canon, &binding, &badge_v1, &badge_v2, Some(path));
    }
    Ok(saved)
}

#[cfg(windows)]
fn model_join_checked(root: &Path, rel: &str) -> Result<std::path::PathBuf> {
    ensure!(crate::model::valid_path(rel), "invalid workspace-relative path");
    Ok(root.join(rel.replace('/', "\\")))
}

pub(crate) fn mask_from_policy_and_split(eff: Effective, split: SplitSettingV2) -> u32 {
    let mut mask = 0u32;
    if eff.content_crypt {
        mask |= crate::storage_transforms::BADGE_CRYPT;
    }
    if eff.compress != PCompression::Off {
        mask |= crate::storage_transforms::BADGE_COMPRESS;
    }
    if eff.pack {
        mask |= crate::storage_transforms::BADGE_PACK;
    }
    if eff.self_preview {
        mask |= crate::storage_transforms::BADGE_PREVIEW;
    }
    if !matches!(split, SplitSettingV2::Off) {
        mask |= crate::storage_transforms::BADGE_SPLIT;
    }
    mask
}

#[cfg(windows)]
fn refresh_immediate_policy_badges(
    root_canon: &Path,
    state_canon: &Path,
    binding: &Binding,
    policy: &Policy,
    split_policy: &LargeFileSplitPolicyV2,
    target_rel: Option<&str>,
) {
    // Bounded immediate refresh so newly applied rules show all 5 Explorer
    // preprocessor icons promptly across every driver (WPS, OneDrive, Google
    // Drive, Direct, ManagedLocal) without walking 10M-file trees.
    if !crate::cloud::owned_root(root_canon).unwrap_or(false) {
        return;
    }
    let Ok(rules) = crate::exclusions::Rules::read(state_canon) else {
        return;
    };
    let start_rel = target_rel
        .map(|s| s.replace('\\', "/").trim_matches('/').to_owned())
        .unwrap_or_default();
    let start_abs = if start_rel.is_empty() {
        root_canon.to_path_buf()
    } else {
        root_canon.join(start_rel.replace('/', "\\"))
    };
    if !start_abs.is_dir() {
        return;
    }
    const MAX_DIRS: usize = 256;
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((start_rel, start_abs));
    let mut visited = 0usize;
    while let Some((rel, abs)) = queue.pop_front() {
        if visited >= MAX_DIRS {
            break;
        }
        visited += 1;
        if !rel.is_empty() && !rules.excludes(&rel) {
            let probe = format!("{rel}/__badge_probe__");
            if let Ok(eff) = policy.resolve(binding, &probe, true, true) {
                let split = split_policy.resolve(binding, &probe).unwrap_or(SplitSettingV2::Off);
                let mask = mask_from_policy_and_split(eff, split);
                let _ = crate::platform::processor_indicators(&abs, mask);
            }
        }
        let Ok(entries) = fs::read_dir(&abs) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited + queue.len() >= MAX_DIRS {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".cloudsync-work" || name.starts_with(".cloudsync") {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if !rules.excludes(&child_rel) {
                queue.push_back((child_rel, entry.path()));
            }
        }
    }
}

pub(crate) fn desktop_reconcile_directory(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    let (root_canon, state_canon, ..) =
        load_workspace_explorer_state_with_storage(workspace_root, state_dir, storage, false)?;
    let relative = match target.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some(".") => String::new(),
        Some(raw) => {
            let p = Path::new(raw);
            if p.is_absolute() {
                let target_canon = p.canonicalize().context("target path does not exist")?;
                if target_canon == root_canon {
                    String::new()
                } else {
                    target_canon
                        .strip_prefix(&root_canon)
                        .context("target path is outside the workspace")?
                        .to_string_lossy()
                        .replace('\\', "/")
                }
            } else {
                raw.replace('\\', "/").trim_matches('/').to_owned()
            }
        }
    };
    let mut target_kind = "dir";
    if !relative.is_empty() {
        ensure!(crate::model::valid_path(&relative), "invalid target path");
        ensure!(
            !crate::exclusions::Rules::read(&state_canon)?.excludes(&relative),
            "target path is excluded from synchronization"
        );
        let full = root_canon.join(relative.replace('/', "\\"));
        if full.is_dir() {
            crate::storage_transforms::PreprocessorReconcileQueue::enqueue_directory_now(
                &state_canon,
                &relative,
            )?;
        } else if full.is_file() {
            target_kind = "file";
            crate::storage_transforms::PreprocessorReconcileQueue::enqueue_file_now(
                &state_canon,
                &relative,
            )?;
        } else {
            anyhow::bail!("target path does not exist");
        }
    } else {
        crate::storage_transforms::PreprocessorReconcileQueue::enqueue_directory_now(
            &state_canon,
            "",
        )?;
    }
    Ok(serde_json::json!({
        "ok": true,
        "path": relative,
        "kind": target_kind,
        "queued": true,
    }))
}

pub fn workspace_explorer_policy_set_default(
    workspace_root: &Path,
    state_dir: &Path,
    input: ProcessorDefaultEditInput,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    workspace_explorer_policy_set_default_with_storage(
        workspace_root,
        state_dir,
        None,
        input,
        TriBoolChoice::Inherit,
        target,
    )
}

pub fn workspace_explorer_policy_set_default_with_storage(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    input: ProcessorDefaultEditInput,
    pack: TriBoolChoice,
    target: Option<&str>,
) -> Result<serde_json::Value> {
    desktop_set_default(workspace_root, state_dir, storage, input, pack, target, None)
}

pub(crate) fn desktop_set_default(
    workspace_root: &Path,
    state_dir: &Path,
    storage: Option<&Path>,
    input: ProcessorDefaultEditInput,
    pack: TriBoolChoice,
    target: Option<&str>,
    desktop: Option<DesktopEdit>,
) -> Result<serde_json::Value> {
    let (root_canon, state_canon, storage_binding, binding, cur_v1, cur_ctrl_gen, cur_v2, _) =
        load_workspace_explorer_state_with_storage(workspace_root, state_dir, storage, true)?;
    let next_pack = pack.into_option().unwrap_or(cur_v1.default_effective().pack);
    let (next_v1, next_v2) =
        default_rules_with_pack(&binding, &cur_v1, &cur_v2, &input, next_pack)?;
    #[cfg(windows)]
    let (badge_v1, badge_v2) = (next_v1.clone(), next_v2.clone());
    let saved = save_workspace_explorer_state(
        desktop,
        &root_canon,
        &state_canon,
        storage_binding,
        &cur_v1,
        cur_ctrl_gen,
        &cur_v2,
        input.expected_revision,
        next_v1,
        input.expected_split_revision,
        next_v2,
        target,
        target,
    )?;
    #[cfg(windows)]
    refresh_immediate_policy_badges(&root_canon, &state_canon, &binding, &badge_v1, &badge_v2, None);
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transform_draft_and_revision_preserve_independent_history_fields()->Result<()>{
        let binding=Binding::new("cloudsync-workspace","fixture-state","fixture-root")
            .map_err(|_|anyhow::anyhow!("binding"))?;
        let mut raw=serde_json::to_value(Policy::new(binding,Effective::default(),vec![]).unwrap())?;
        raw["history_enabled"]=false.into();raw["history_max_versions"]=3.into();
        let policy:Policy=serde_json::from_value(raw)?;
        let draft=policy.transform_rules_draft(Effective{compress:PCompression::Zstd,..Effective::default()},vec![])?;
        let next=policy_with_revision(&draft,1)?;
        assert_eq!(next.history_max_versions(),Some(3));assert!(!next.history_enabled());
        assert_eq!(next.history_strategy(),policy.history_strategy());
        assert_eq!(next.revision(),1);
        Ok(())
    }


    #[test]
    fn mask_from_policy_and_split_covers_all_five_badges() {
        let split_on = SplitSettingV2::Configured {
            format: SplitFormatV2::RcloneSimpleJson,
            threshold_bytes: 1024 * 1024 * 1024,
            part_bytes: 256 * 1024 * 1024,
        };
        assert_eq!(mask_from_policy_and_split(Effective::default(), SplitSettingV2::Off), 0);
        let all = Effective {
            content_crypt: true,
            name: NameMode::Plain,
            compress: PCompression::Gzip,
            pack: true,
            self_preview: true,
        };
        assert_eq!(mask_from_policy_and_split(all, split_on), 0x1F);
        let zstd_crypt = Effective {
            content_crypt: true,
            name: NameMode::Plain,
            compress: PCompression::Zstd,
            pack: false,
            self_preview: false,
        };
        assert_eq!(mask_from_policy_and_split(zstd_crypt, SplitSettingV2::Off), 0x03);
    }

    #[test]
    fn desktop_reconcile_directory_accepts_root_dir_and_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        let state = temp.path().join("index");
        let storage = temp.path().join("wps.json");
        fs::create_dir_all(root.join("CompFolder"))?;
        fs::write(root.join("CompFolder/before.txt"), b"hello world")?;
        fs::create_dir(&state)?;
        fs::write(&storage, br#"{"backend":"wps","processor_family":"cloudsync","options":{}}"#)?;
        let v_root = desktop_reconcile_directory(&root, &state, Some(&storage), Some(""))?;
        assert_eq!(v_root["ok"], true);
        assert_eq!(v_root["kind"], "dir");
        let v_dir = desktop_reconcile_directory(&root, &state, Some(&storage), Some("CompFolder"))?;
        assert_eq!(v_dir["ok"], true);
        assert_eq!(v_dir["kind"], "dir");
        let v_file = desktop_reconcile_directory(&root, &state, Some(&storage), Some("CompFolder/before.txt"))?;
        assert_eq!(v_file["ok"], true);
        assert_eq!(v_file["kind"], "file");
        let jobs = crate::storage_transforms::PreprocessorReconcileQueue::due_jobs(&state)?;
        assert!(jobs.iter().any(|j| j.path == "CompFolder/before.txt" && j.not_before_unix == 0));
        assert!(jobs.iter().any(|j| j.path == "CompFolder" && j.not_before_unix == 0));
        assert!(jobs.iter().any(|j| j.path.is_empty() && j.not_before_unix == 0));
        Ok(())
    }

    #[test]
    fn compression_levels_follow_effective_algorithm_and_reject_bad_edits() -> Result<()> {
        let binding = Binding::new("native", "strength", "owned").unwrap();
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        fs::create_dir(root.join("Docs"))?;
        fs::write(root.join("Docs/a.bin"), b"owned")?;
        let mut options = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_compress_level".into(), "21".into()),
        ]);
        let (base, _) = seed_policy_from_wps_options(binding.clone(), &options)?;
        assert_eq!(base.compression_level("other.bin", false), 21);
        let split = LargeFileSplitPolicyV2::off(binding.clone());
        let mut edit = ProcessorRuleEditInput {
            compression_level: Some(-1), expected_revision:0, expected_split_revision:0,
            kind:Kind::Directory, path:"Docs".into(), compression:CompressionChoice::Set(PCompression::Gzip),
            content_crypt:TriBoolChoice::Inherit, self_preview:TriBoolChoice::Inherit, split:SplitChoice::Inherit,
        };
        let (dir, _) = upsert_rules(&binding, &base, &split, &root, &edit)?;
        assert_eq!(dir.compression_level("Docs", true), 0);
        assert_eq!(dir.compression_level("Docs/a.bin", false), 0);
        edit.kind = Kind::File;
        edit.path = "Docs/a.bin".into();
        edit.compression = CompressionChoice::Set(PCompression::Zstd);
        let (child, _) = upsert_rules(&binding, &dir, &split, &root, &edit)?;
        assert_eq!(child.compression_level("Docs/a.bin", false), 21);
        edit.compression_level = Some(22);
        let (child, _) = upsert_rules(&binding, &dir, &split, &root, &edit)?;
        assert_eq!(child.compression_level("Docs/a.bin", false), 22);
        let mut serialized = serde_json::to_value(&child)?;
        assert_eq!(serde_json::from_value::<Policy>(serialized.clone())?, child);
        serialized["levels"]["files"]["docs/a.bin"] = serde_json::json!(23);
        assert!(serde_json::from_value::<Policy>(serialized).is_err());
        edit.compression = CompressionChoice::Inherit;
        assert!(upsert_rules(&binding, &dir, &split, &root, &edit).is_err());
        options.insert("transform_compress".into(), "gzip".into());
        assert!(seed_policy_from_wps_options(binding, &options).is_err());
        Ok(())
    }

    #[test]
    fn desktop_bound_wps_allows_only_encoder_strength_and_preserves_old_drafts() -> Result<()> {
        const MIB: u64 = 1024 * 1024;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("workspace");
        let state = temp.path().join("index");
        let storage = temp.path().join("wps.json");
        fs::create_dir_all(root.join("Team"))?;
        fs::create_dir(&state)?;
        fs::write(&storage, br#"{"backend":"wps","processor_family":"cloudsync","options":{"transform_compress":"zstd","transform_compress_level":"21"}}"#)?;
        let split = match SplitChoice::parse("rclone", Some(256 * MIB), Some(16 * MIB))? {
            SplitChoice::Set(value) => value,
            _ => unreachable!(),
        };
        let mut input = ProcessorDefaultEditInput {
            expected_revision:0, expected_split_revision:0, compression:PCompression::Zstd,
            compression_level:None, content_crypt:false, self_preview:false, split,
        };
        let draft = workspace_explorer_policy_set_default_with_storage(
            &root,&state,Some(&storage),input.clone(),TriBoolChoice::Inherit,None)?;
        assert_eq!(draft["format_bound"],false);
        assert_eq!(draft["default"]["compression_level"],21);
        input.expected_revision = draft["policy_revision"].as_u64().unwrap();
        input.expected_split_revision = draft["split_revision"].as_u64().unwrap();
        let db=rusqlite::Connection::open(state.join("wps-sync.db"))?;
        db.execute_batch(r#"CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT);
            INSERT INTO wps_meta VALUES ('display_roots_v1','["Team"]');"#)?;
        drop(db);
        let inspect = || workspace_explorer_policy_get_with_storage(&root,&state,Some(&storage),Some("Team"));
        let before = inspect()?;
        assert_eq!(before["format_bound"],false);
        assert_eq!(before["format_editable"],true);
        assert_eq!(before["compression_level_editable"],true);
        assert_eq!(before["format_limit_reason"],"");
        let desktop=Some(DesktopEdit{wps_key_ready:None});
        let save=|edit|desktop_set_default(&root,&state,Some(&storage),edit,TriBoolChoice::Inherit,Some("Team"),desktop);
        let original=fs::read(&storage)?;
        let mut wrong=input.clone();
        wrong.split=SplitSettingV2::Off;
        assert!(save(wrong).is_err());
        assert_eq!(fs::read(&storage)?,original);
        input.compression_level=Some(22);
        let saved=save(input.clone())?;
        assert_eq!(saved["default"]["compression_level"],22);
        assert_eq!(saved["default"]["split_part_bytes"],16*MIB);
        let mut rule=ProcessorRuleEditInput{
            expected_revision:saved["policy_revision"].as_u64().unwrap(),
            expected_split_revision:input.expected_split_revision,
            compression:CompressionChoice::Set(PCompression::Zstd),compression_level:Some(18),
            kind:Kind::Directory,path:"Team".into(),content_crypt:TriBoolChoice::Inherit,
            self_preview:TriBoolChoice::Inherit,split:SplitChoice::Inherit,
        };
        let set_rule=|edit|desktop_set_rule(&root,&state,Some(&storage),edit,TriBoolChoice::Inherit,Some("Team"),desktop);
        let changed=set_rule(rule.clone())?;
        assert_eq!(changed["target"]["effective"]["compression_level"],18);
        // Switching compression algorithm on an existing workspace now succeeds!
        let mut switch_algo=input.clone();
        switch_algo.expected_revision=changed["policy_revision"].as_u64().unwrap();
        switch_algo.compression=PCompression::Gzip;
        switch_algo.compression_level=Some(7);
        let switched=save(switch_algo)?;
        assert_eq!(switched["default"]["compression"],"gzip");
        assert_eq!(switched["default"]["compression_level"],7);
        let reread=inspect()?;
        for field in ["format_bound","format_editable","compression_level_editable","format_limit_reason"] {
            assert_eq!(saved[field],before[field]);
            assert_eq!(changed[field],reread[field]);
        }
        let json:serde_json::Value=serde_json::from_slice(&fs::read(&storage)?)?;
        assert_eq!(json["options"]["transform_compress"],"gzip");
        assert!(json["options"].get("transform_rules").is_some());
        Ok(())
    }

    #[test]
    fn desktop_bound_plain_wps_refuses_inert_rules_and_strength() -> Result<()> {
        let temp=tempfile::tempdir()?;
        let root=temp.path().join("workspace");
        let state=temp.path().join("index");
        let storage=temp.path().join("wps.json");
        fs::create_dir_all(root.join("Team"))?;
        fs::create_dir(&state)?;
        let original=br#"{"backend":"wps","processor_family":"cloudsync","options":{}}"#;
        fs::write(&storage,original)?;
        let db=rusqlite::Connection::open(state.join("wps-sync.db"))?;
        db.execute_batch(r#"CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT);
            INSERT INTO wps_meta VALUES ('display_roots_v1','["Team"]');"#)?;
        drop(db);
        // Bound plain WPS workspaces now allow dynamic preprocessor & level edits.
        let info=workspace_explorer_policy_get_with_storage(&root,&state,Some(&storage),Some("Team"))?;
        assert_eq!(info["format_editable"],true);
        assert_eq!(info["compression_level_editable"],true);
        // Invalid/unsupported edits must still fail closed without mutating storage.
        for (mode,level,crypt,pack,key_ready) in [
            (CompressionChoice::Set(PCompression::Gzip),Some(10),TriBoolChoice::Inherit,TriBoolChoice::Inherit,None),
            (CompressionChoice::Inherit,None,TriBoolChoice::Inherit,TriBoolChoice::On,None),
            (CompressionChoice::Inherit,None,TriBoolChoice::On,TriBoolChoice::Inherit,Some(false)),
        ]{
            let edit=ProcessorRuleEditInput{
                expected_revision:0,expected_split_revision:0,compression:mode,compression_level:level,
                kind:Kind::Directory,path:"Team".into(),content_crypt:crypt,
                self_preview:TriBoolChoice::Inherit,split:SplitChoice::Inherit,
            };
            assert!(desktop_set_rule(&root,&state,Some(&storage),edit,pack,Some("Team"),
                Some(DesktopEdit{wps_key_ready:key_ready})).is_err());
        }
        assert_eq!(fs::read(&storage)?.as_slice(),original);
        // A valid dynamic directory compression rule succeeds and persists.
        let valid=ProcessorRuleEditInput{
            expected_revision:0,expected_split_revision:0,
            compression:CompressionChoice::Set(PCompression::Gzip),compression_level:Some(5),
            kind:Kind::Directory,path:"Team".into(),content_crypt:TriBoolChoice::Inherit,
            self_preview:TriBoolChoice::Inherit,split:SplitChoice::Inherit,
        };
        let saved=desktop_set_rule(&root,&state,Some(&storage),valid,TriBoolChoice::Inherit,Some("Team"),
            Some(DesktopEdit{wps_key_ready:None}))?;
        assert_eq!(saved["target"]["effective"]["compression"],"gzip");
        assert_eq!(saved["target"]["effective"]["compression_level"],5);
        let parsed:serde_json::Value=serde_json::from_slice(&fs::read(&storage)?)?;
        assert!(parsed["options"].get("transform_rules").is_some());
        assert!(parsed["options"].get("transform_write_levels").is_some());
        Ok(())
    }

    #[test]
    fn compression_levels_roundtrip_without_wps_format_migration() -> Result<()> {
        use wps365_sdk::transform::TransformPolicyV2;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        fs::create_dir(root.join("Docs"))?;
        fs::write(root.join("Docs/a.bin"), b"owned")?;
        fs::write(root.join("wps-sync.db"), b"bound")?;
        let binding = Binding::new("native", "levels", "owned").unwrap();
        let options = BTreeMap::from([
            ("transform_compress".into(), "gzip".into()),
            ("transform_compress_level".into(), "4".into()),
        ]);
        let credentials = BTreeMap::new();
        let before = TransformPolicyV2::from_options(&options, &credentials)?;
        let (old, _) = seed_policy_from_wps_options(binding.clone(), &options)?;
        assert_eq!(old.levels.default, 4);
        let split = LargeFileSplitPolicyV2::off(binding.clone());
        let mut edit = ProcessorRuleEditInput {
            compression_level: Some(9), expected_revision:0, expected_split_revision:0,
            kind:Kind::Directory, path:"Docs".into(), compression:CompressionChoice::Inherit,
            content_crypt:TriBoolChoice::Inherit, self_preview:TriBoolChoice::Inherit, split:SplitChoice::Inherit,
        };
        let (dir, _) = upsert_rules(&binding, &old, &split, &root, &edit)?;
        edit.path = "Docs/a.bin".into();
        edit.kind = Kind::File;
        edit.compression_level = Some(0);
        let (file, _) = upsert_rules(&binding, &dir, &split, &root, &edit)?;
        let storage = root.join("config.json");
        save_storage_transforms(&root, &storage, &serde_json::json!({"options":options}), &options, &credentials, &file)?;
        let saved:serde_json::Value = serde_json::from_slice(&fs::read(storage)?)?;
        let updated = extract_string_map(saved.get("options"));
        let after = TransformPolicyV2::from_options(&updated, &credentials)?;
        assert_eq!(before.fingerprint(), after.fingerprint());
        assert_eq!(after.transform_for_path("Docs/a.bin")?.unwrap().config().gzip_level,6);
        assert_eq!(after.transform_for_path("Docs/b.bin")?.unwrap().config().gzip_level,9);
        assert_eq!(after.transform_for_path("Other/b.bin")?.unwrap().config().gzip_level,4);
        assert_eq!(seed_policy_from_wps_options(binding.clone(), &updated)?.0, file);
        edit.compression_level = Some(-1);
        let (inherit, _) = upsert_rules(&binding, &file, &split, &root, &edit)?;
        assert_eq!(inherit,dir);
        edit.compression_level = Some(10);
        assert!(upsert_rules(&binding, &file, &split, &root, &edit).is_err());
        Ok(())
    }

    #[test]
    fn opt_in_pack_policy_drafts_preserve_rules_and_do_not_activate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        fs::create_dir(root.join("Docs"))?;
        fs::write(root.join("Docs/a.bin"), b"owned synthetic")?;
        let binding = Binding::new("native", "pack-draft", "owned").unwrap();
        let policy = Policy::new(binding.clone(), Effective::default(), vec![]).unwrap();
        let split = LargeFileSplitPolicyV2::off(binding.clone());
        let mut edit = ProcessorRuleEditInput { compression_level: None,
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
        let default = ProcessorDefaultEditInput { compression_level: None, expected_revision: 0, expected_split_revision: 0,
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
    fn ordinary_workspace_processor_policy_saves_atomically_with_cas() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let workspace = base.join("w");
        let state = base.join("s");
        security::create_private(&workspace)?;
        security::create_private(&state)?;
        fs::create_dir(workspace.join("Docs"))?;

        let before = workspace_explorer_policy_get(&workspace, &state, None)?;
        assert_eq!(before["execution_scope"], "ordinary_configuration_preview_only");
        assert_eq!(before["activated"], false);
        assert_eq!(before["processor_write_active"], false);
        assert_eq!(before["configuration_saved"], false);
        assert_eq!(before["key_ready"], false);
        assert_eq!(before["split_execution_active"], false);

        let saved = workspace_explorer_policy_set_default_with_storage(
            &workspace,
            &state,
            None,
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Gzip,
                content_crypt: false,
                self_preview: false,
                split: SplitSettingV2::Off,
            },
            TriBoolChoice::On,
            None,
        )?;
        assert_eq!(saved["execution_scope"], "workspace_policy_saved");
        assert_eq!(saved["configuration_saved"], true);
        assert_eq!(saved["activated"], false);
        assert_eq!(saved["processor_write_active"], false);
        assert_eq!(saved["policy_revision"], 1);
        assert_eq!(saved["default"]["compression"], "gzip");
        assert_eq!(saved["default"]["pack"], true);

        // Stale CAS revision 0 must fail closed.
        assert!(workspace_explorer_policy_set_rule_with_storage(
            &workspace,
            &state,
            None,
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Docs".into(),
                compression: CompressionChoice::Set(PCompression::Zstd),
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Inherit,
            },
            TriBoolChoice::Off,
            None,
        )
        .is_err());

        // Valid CAS revision 1 saves rule & pack override.
        let s2 = workspace_explorer_policy_set_rule_with_storage(
            &workspace,
            &state,
            None,
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Docs".into(),
                compression: CompressionChoice::Set(PCompression::Zstd),
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Set(SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: DEFAULT_SPLIT_THRESHOLD_BYTES,
                    part_bytes: DEFAULT_SPLIT_PART_BYTES,
                }),
            },
            TriBoolChoice::Off,
            Some("Docs"),
        )?;
        assert_eq!(s2["policy_revision"], 2);
        assert_eq!(s2["split_revision"], 1);
        assert_eq!(s2["target"]["effective"]["compression"], "zstd");
        assert_eq!(s2["target"]["effective"]["pack"], false);
        assert_eq!(s2["target"]["effective"]["split_mode"], "rclone_simple_json");

        let reread = workspace_explorer_policy_get(&workspace, &state, Some("Docs"))?;
        assert_eq!(reread["execution_scope"], "workspace_policy_saved");
        assert_eq!(reread["configuration_saved"], true);
        assert_eq!(reread["policy_revision"], 2);
        assert_eq!(reread["split_revision"], 1);
        assert_eq!(reread["default"]["pack"], true);
        assert_eq!(reread["target"]["effective"]["pack"], false);
        assert!(fs::symlink_metadata(state.join("sync.request")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        Ok(())
    }

    #[test]
    fn wps_storage_processor_policy_seeds_and_updates_storage_json_atomically() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let workspace = base.join("w");
        let state = base.join("s");
        security::create_private(&workspace)?;
        security::create_private(&state)?;
        fs::create_dir(workspace.join("Docs"))?;

        let storage_path = base.join("wps.json");
        let initial_storage = serde_json::json!({
            "backend": "wps",
            "processor_family":"cloudsync",
            "options": {
                "drive_id": "drv-123",
                "transform_encrypt": "false",
                "transform_compress": "gzip",
                "transform_crypt_password": "synthetic-wps-test-key",
                "transform_rules": serde_json::to_string(&vec![
                    wps365_sdk::transform::TransformPathRuleV2 {
                        kind: wps365_sdk::transform::TransformRuleKindV2::Directory,
                        path: "Docs".into(),
                        patch: wps365_sdk::transform::TransformRulePatchV2 {
                            encrypt: Some(true),
                            compress: Some(wps365_sdk::transform::CompressModeV2::Zstd),
                        },
                    }
                ])?
            },
            "credentials": {
                "cookie": "WPS_COOKIE_ENV"
            }
        });
        fs::write(&storage_path, serde_json::to_vec_pretty(&initial_storage)?)?;

        // First get without explorer-processor-policy.json seeds from WPS storage JSON!
        let seeded = workspace_explorer_policy_get_with_storage(
            &workspace,
            &state,
            Some(&storage_path),
            Some("Docs"),
        )?;
        assert_eq!(seeded["execution_scope"], "wps_storage_transforms");
        assert_eq!(seeded["configuration_saved"], true);
        assert_eq!(seeded["activated"], true);
        assert_eq!(seeded["key_ready"], true);
        assert_eq!(seeded["policy_revision"], 0);
        assert_eq!(seeded["default"]["compression"], "gzip");
        assert_eq!(seeded["default"]["content_crypt"], false);
        assert_eq!(seeded["target"]["effective"]["compression"], "zstd");
        assert_eq!(seeded["target"]["effective"]["content_crypt"], true);

        // Update default via set-default; existing Docs rule and unrelated keys/credentials stay preserved!
        let updated = workspace_explorer_policy_set_default_with_storage(
            &workspace,
            &state,
            Some(&storage_path),
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Zstd,
                content_crypt: true,
                self_preview: false,
                split: SplitSettingV2::Off,
            },
            TriBoolChoice::Inherit,
            None,
        )?;
        assert_eq!(updated["execution_scope"], "wps_storage_transforms");
        assert_eq!(updated["policy_revision"], 1);
        assert_eq!(updated["default"]["compression"], "zstd");
        assert_eq!(updated["default"]["content_crypt"], true);

        let on_disk: serde_json::Value = serde_json::from_slice(&fs::read(&storage_path)?)?;
        assert_eq!(on_disk["backend"], "wps");
        assert_eq!(on_disk["options"]["drive_id"], "drv-123");
        assert_eq!(on_disk["options"]["transform_crypt_password"], "synthetic-wps-test-key");
        assert_eq!(on_disk["options"]["transform_encrypt"], "true");
        assert_eq!(on_disk["options"]["transform_compress"], "zstd");
        assert_eq!(on_disk["credentials"]["cookie"], "WPS_COOKIE_ENV");
        let parsed_rules = wps365_sdk::transform::TransformPolicyV2::parse_rules_json(
            on_disk["options"]["transform_rules"].as_str(),
        )?;
        assert_eq!(parsed_rules.len(), 1);
        assert_eq!(parsed_rules[0].path, "docs");

        // Remove Docs rule and verify transform_rules is cleaned up in storage JSON.
        let removed = workspace_explorer_policy_remove_rule_with_storage(
            &workspace,
            &state,
            Some(&storage_path),
            1,
            0,
            Kind::Directory,
            "Docs",
            None,
        )?;
        assert_eq!(removed["policy_revision"], 2);
        let on_disk2: serde_json::Value = serde_json::from_slice(&fs::read(&storage_path)?)?;
        assert!(on_disk2["options"].get("transform_rules").is_none());
        assert_eq!(on_disk2["options"]["drive_id"], "drv-123");
        assert_eq!(on_disk2["credentials"]["cookie"], "WPS_COOKIE_ENV");
        Ok(())
    }

    #[test]
    fn direct_s3_route_processor_policy_updates_in_place_preserving_owner_identity() -> Result<()> {
        use crate::direct_s3_processor_route::{DirectS3RouteConfig, RouteLimitsConfig};
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let workspace = base.join("w");
        let state = base.join("s");
        security::create_private(&workspace)?;
        security::create_private(&state)?;
        fs::create_dir(workspace.join("Big"))?;

        let storage_path = base.join("s3.json");
        fs::write(
            &storage_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "backend": "s3",
                "processor_family":"cloudsync",
                "options": { "bucket": "test-bucket", "endpoint": "https://s3.example.test" }
            }))?,
        )?;

        let binding = Binding::new("direct-s3", "inst-1", "root-1")
            .map_err(|_| anyhow::anyhow!("binding"))?;
        let initial_policy = policy_with_revision(
            &Policy::new(binding.clone(), Effective::default(), vec![])
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            1,
        )?;
        let initial_split = LargeFileSplitPolicyV2::off(binding.clone());
        let repo_id = "1".repeat(64);
        let owner_incarnation = "2".repeat(64);
        let remote_epoch = "3".repeat(64);
        let dest_digest = "4".repeat(64);
        let route = DirectS3RouteConfig {
            schema: 1,
            enabled: true,
            binding: binding.clone(),
            destination_digest: dest_digest.clone(),
            repo_id: repo_id.clone(),
            owner_incarnation: owner_incarnation.clone(),
            remote_epoch: remote_epoch.clone(),
            expected_selection_revision: 0,
            expected_policy_revision: 1,
            expected_split_revision: 0,
            pack_target_bytes: 16 * 1024 * 1024,
            limits: RouteLimitsConfig::standard_large(),
            policy: initial_policy,
            split: initial_split,
            key_params: None,
            master_key_env: None,
        };
        route.save_atomic(&state)?;

        let got = workspace_explorer_policy_get_with_storage(
            &workspace,
            &state,
            Some(&storage_path),
            None,
        )?;
        assert_eq!(got["execution_scope"], "direct_s3_pack_split_route");
        assert_eq!(got["activated"], true);
        assert_eq!(got["policy_revision"], 1);
        assert_eq!(got["split_revision"], 0);

        let updated = workspace_explorer_policy_set_rule_with_storage(
            &workspace,
            &state,
            Some(&storage_path),
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Big".into(),
                compression: CompressionChoice::Set(PCompression::Zstd),
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Set(SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: DEFAULT_SPLIT_THRESHOLD_BYTES,
                    part_bytes: DEFAULT_SPLIT_PART_BYTES,
                }),
            },
            TriBoolChoice::On,
            Some("Big"),
        )?;
        assert_eq!(updated["execution_scope"], "direct_s3_pack_split_route");
        assert_eq!(updated["policy_revision"], 2);
        assert_eq!(updated["split_revision"], 1);
        assert_eq!(updated["split_execution_active"], true);
        assert_eq!(updated["target"]["effective"]["pack"], true);
        assert_eq!(updated["target"]["effective"]["compression"], "zstd");

        let reloaded = DirectS3RouteConfig::load_if_present(&state)?.expect("route present");
        assert_eq!(reloaded.repo_id, repo_id);
        assert_eq!(reloaded.owner_incarnation, owner_incarnation);
        assert_eq!(reloaded.remote_epoch, remote_epoch);
        assert_eq!(reloaded.destination_digest, dest_digest);
        assert_eq!(reloaded.expected_policy_revision, 2);
        assert_eq!(reloaded.policy.revision(), 2);
        assert_eq!(reloaded.expected_split_revision, 1);
        assert_eq!(reloaded.split.revision(), 1);
        Ok(())
    }

    #[test]
    fn managed_outbox_refreezes_stale_recipe_after_policy_edit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?.join("root");
        crate::managed_local_security::create_private(&base)?;
        let ws = base.join("ws");
        let repo_dir = base.join("repo");
        let state = base.join("state");
        fs::create_dir(&ws)?;

        let master = Zeroizing::new("synthetic-outbox-refreeze-master-key-2026".to_owned());
        std::env::set_var(MASTER_ENV, master.as_str());
        run(&state, Action::Init {
            workspace: ws.clone(),
            repository: repo_dir.clone(),
            compression: Compression::Raw,
            content_crypt: false,
        })?;
        let session = ManagedSession::open_owned_master(&state, master)?;
        let payload = b"queued before policy edit; should re-freeze cleanly ".repeat(128);
        fs::write(ws.join("queued.txt"), &payload)?;

        // Stage a pending upload under the legacy (revision 1) recipe.
        session.fixture_stage_new_upload_before_candidate("queued.txt")?;

        // User edits processor policy while upload is still queued in outbox!
        let edited = session.processor_policy_set_default(
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Zstd,
                content_crypt: true,
                self_preview: false,
                split: SplitSettingV2::Off,
            },
            None,
        )?;
        assert_eq!(edited["policy_revision"], 1);

        // Next sync_once must re-freeze the queued upload against the active policy
        // instead of permanently wedging `queued.txt`!
        let report = session.sync_once()?;
        assert_eq!(report.uploaded, 1);
        assert!(report.deferred.is_empty());
        assert!(report.conflicts.is_empty());

        let repo = LocalManagedRepository::open(
            &session.profile.repository,
            session.profile.public.binding.clone(),
            &session.profile.public.repo_id,
            &session.authority,
        )?;
        let g = repo.catalog_latest(&session.keys.catalog)?;
        let cat = repo.read_catalog(g, &session.keys.catalog)?;
        let file = cat.file_by_path("queued.txt").context("queued.txt committed")?;
        let out = repo.current_processor_outcome(
            &file.id,
            &file.path,
            &session.keys.manifest,
            &session.keys.catalog,
        )?;
        assert_eq!(out.compression, ProcessorCompressionObserved::Zstd);
        assert!(out.content_encrypted);
        assert_eq!(out.record_policy_revision, 2);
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
        let applied=session.processor_policy_set_default(ProcessorDefaultEditInput{ compression_level: None,expected_revision:0,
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
        session.processor_policy_set_default(ProcessorDefaultEditInput{ compression_level: None,expected_revision:0,expected_split_revision:0,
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
        session.processor_policy_set_default(ProcessorDefaultEditInput{ compression_level: None,expected_revision:0,expected_split_revision:0,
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
        assert!(reopened.processor_policy_set_default(ProcessorDefaultEditInput{ compression_level: None,expected_revision:1,expected_split_revision:0,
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
            ProcessorRuleEditInput { compression_level: Some(8),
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
        assert_eq!(s1["target"]["effective"]["compression_level"], 8);
        assert_eq!(s1["target"]["effective"]["content_crypt"], true);
        assert_eq!(s1["target"]["effective"]["split_mode"], "rclone_simple_json");
        assert_eq!(s1["processor_write_active"], true);
        assert_eq!(s1["split_configured"], true);
        assert_eq!(s1["split_execution_active"], false);
        assert_eq!(s1["split_execution_scope"], "configuration_only");

        // Stale CAS revision 0 must fail closed!
        assert!(session_a
            .processor_policy_set_rule(
                ProcessorRuleEditInput { compression_level: None,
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
            ProcessorRuleEditInput { compression_level: None,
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
            ProcessorRuleEditInput { compression_level: None,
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

    #[test]
    fn ordinary_workspace_allows_default_internal_state_and_all_backends() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;

        // 1. WPS 365 workspace using Desktop's default internal state (<root>\.cloudsync-work\index)
        //    with NO pre-existing state dir, NO explorer-processor-policy.json, NO transform_* fields,
        //    and a UTF-8 BOM-prefixed WPS storage JSON!
        let wps_root = base.join("wps-work");
        let wps_internal_state = wps_root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        fs::create_dir_all(wps_root.join("Archive"))?;
        let wps_storage = base.join("wps-bom.json");
        let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
        bom_bytes.extend_from_slice(
            serde_json::to_vec_pretty(&serde_json::json!({
                "backend": "wps",
                "processor_family":"cloudsync",
                "options": {
                    "folders": "12345:0",
                    "cloud_files": "true"
                },
                "credentials": {
                    "cookie": "WPS_COOKIE_ENV"
                }
            }))?
            .as_slice(),
        );
        fs::write(&wps_storage, &bom_bytes)?;

        // Read-only get succeeds even before .cloudsync-work\index exists and does NOT create it.
        let initial = workspace_explorer_policy_get_with_storage(
            &wps_root,
            &wps_internal_state,
            Some(&wps_storage),
            Some("Archive"),
        )?;
        assert_eq!(initial["schema"], 1);
        assert_eq!(initial["execution_scope"], "wps_storage_transforms");
        assert_eq!(initial["policy_revision"], 0);
        assert_eq!(initial["default"]["compression"], "off");
        assert_eq!(initial["default"]["content_crypt"], false);
        assert!(!initial["workspace_root"].as_str().unwrap_or("").starts_with(r"\\?\"));
        assert!(!wps_internal_state.exists(), "read-only get must not create missing state dir");

        // Saving defaults creates the internal state dir cleanly and writes WPS storage JSON!
        let saved = workspace_explorer_policy_set_default_with_storage(
            &wps_root,
            &wps_internal_state,
            Some(&wps_storage),
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Zstd,
                content_crypt: false,
                self_preview: false,
                split: SplitSettingV2::Off,
            },
            TriBoolChoice::Off,
            Some("Archive"),
        )?;
        assert_eq!(saved["policy_revision"], 1);
        assert_eq!(saved["default"]["compression"], "zstd");
        assert_eq!(saved["target"]["effective"]["compression"], "zstd");
        assert!(wps_internal_state.is_dir());

        // Subsequent get & set-rule on existing internal state dir work cleanly.
        let rule_saved = workspace_explorer_policy_set_rule_with_storage(
            &wps_root,
            &wps_internal_state,
            Some(&wps_storage),
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Archive".into(),
                compression: CompressionChoice::Set(PCompression::Gzip),
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::Inherit,
            },
            TriBoolChoice::Inherit,
            Some("Archive"),
        )?;
        assert_eq!(rule_saved["policy_revision"], 2);
        assert_eq!(rule_saved["target"]["effective"]["compression"], "gzip");

        // 2. Arbitrary nested state dir (NOT .cloudsync-work\index) and root==state MUST still be rejected!
        let bad_nested = wps_root.join("arbitrary-subdir");
        fs::create_dir(&bad_nested)?;
        assert!(workspace_explorer_policy_get(&wps_root, &bad_nested, None).is_err());
        assert!(workspace_explorer_policy_get(&wps_root, &wps_root, None).is_err());

        // 3. Every ordinary backend loads and saves cleanly with internal state dir:
        //    Direct S3 (without route), WebDAV, SFTP, OneDrive, Google Drive, Restic, and Native Server (None).
        let backends: &[Option<&str>] = &[
            None,
            Some("s3"),
            Some("webdav"),
            Some("sftp"),
            Some("onedrive"),
            Some("google-drive"),
            Some("restic"),
        ];
        for (idx, backend) in backends.iter().enumerate() {
            let ws = base.join(format!("ws-backend-{idx}"));
            let st = ws.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
            fs::create_dir_all(&st)?;
            let storage_path = backend.map(|b| {
                let p = base.join(format!("storage-{idx}.json"));
                fs::write(
                    &p,
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "backend": b,
                        "processor_family":"cloudsync",
                        "options": {}
                    }))
                    .unwrap(),
                )
                .unwrap();
                p
            });
            let got = workspace_explorer_policy_get_with_storage(
                &ws,
                &st,
                storage_path.as_deref(),
                None,
            )?;
            assert_eq!(got["schema"], 1);
            assert_eq!(got["policy_revision"], 0);
            let upd = workspace_explorer_policy_set_default_with_storage(
                &ws,
                &st,
                storage_path.as_deref(),
                ProcessorDefaultEditInput { compression_level: None,
                    expected_revision: 0,
                    expected_split_revision: 0,
                    compression: PCompression::Gzip,
                    content_crypt: false,
                    self_preview: false,
                    split: SplitSettingV2::Off,
                },
                TriBoolChoice::On,
                None,
            )?;
            assert_eq!(upd["policy_revision"], 1);
            assert_eq!(upd["default"]["compression"], "gzip");
            assert_eq!(upd["default"]["pack"], true);
        }

        // 4. Cloud Filter reparse-tag classifier & verbatim display helper verification.
        #[cfg(windows)]
        {
            assert!(is_cloud_filter_reparse_tag(0x9000_001A)); // IO_REPARSE_TAG_CLOUD
            assert!(is_cloud_filter_reparse_tag(0x9000_101A)); // IO_REPARSE_TAG_CLOUD_1
            assert!(is_cloud_filter_reparse_tag(0x9000_F01A)); // IO_REPARSE_TAG_CLOUD_F
            assert!(!is_cloud_filter_reparse_tag(0xA000_000C)); // IO_REPARSE_TAG_SYMLINK
            assert!(!is_cloud_filter_reparse_tag(0xA000_0003)); // IO_REPARSE_TAG_MOUNT_POINT
            assert!(!is_cloud_filter_reparse_tag(0x0000_0000));
            assert_eq!(display_workspace_root(Path::new(r"\\?\D:\work")), r"D:\work");
            assert_eq!(
                display_workspace_root(Path::new(r"\\?\UNC\server\share\work")),
                r"\\server\share\work"
            );
        }
        Ok(())
    }

    #[test]
    fn split_choice_enforces_4_mib_multiple_and_threshold_constraints() -> Result<()> {
        const MIB: u64 = 1024 * 1024;
        for part_mib in [4u64, 16, 64, 256, 1024] {
            let part = part_mib * MIB;
            let parsed = SplitChoice::parse("rclone", None, Some(part))?;
            assert_eq!(
                parsed,
                SplitChoice::Set(SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: DEFAULT_SPLIT_THRESHOLD_BYTES,
                    part_bytes: part,
                })
            );
            let parsed_ol = SplitChoice::parse("openlist", Some(part), Some(part))?;
            assert_eq!(
                parsed_ol,
                SplitChoice::Set(SplitSettingV2::Configured {
                    format: SplitFormatV2::OpenListFolder,
                    threshold_bytes: part,
                    part_bytes: part,
                })
            );
        }

        // When threshold is omitted and part > 1 GiB, threshold defaults to part.
        let large_part = 2048 * MIB;
        assert_eq!(
            SplitChoice::parse("rclone", None, Some(large_part))?,
            SplitChoice::Set(SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                threshold_bytes: large_part,
                part_bytes: large_part,
            })
        );
        // 4 GiB upper boundary passes.
        assert_eq!(
            SplitChoice::parse("rclone", None, Some(MAX_SPLIT_PART_BYTES))?,
            SplitChoice::Set(SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                threshold_bytes: MAX_SPLIT_PART_BYTES,
                part_bytes: MAX_SPLIT_PART_BYTES,
            })
        );

        // Reject invalid part sizes (0, 1 MiB, 5 MiB, 6 MiB, > 4 GiB).
        for bad_part in [0u64, MIB, 5 * MIB, 6 * MIB, MAX_SPLIT_PART_BYTES + 4 * MIB] {
            let err = SplitChoice::parse("rclone", Some(DEFAULT_SPLIT_THRESHOLD_BYTES), Some(bad_part))
                .expect_err("expected invalid split part size to fail");
            assert!(
                err.to_string().contains("positive integer multiple of 4 MiB"),
                "unexpected error for part={bad_part}: {err}"
            );
        }

        // Reject threshold < part.
        let err = SplitChoice::parse("openlist", Some(32 * MIB), Some(64 * MIB))
            .expect_err("expected threshold < part to fail");
        assert!(
            err.to_string().contains("greater than or equal to split part size"),
            "unexpected error for threshold < part: {err}"
        );

        // Inherit and off remain valid without configuring split sizing.
        assert_eq!(SplitChoice::parse("inherit", None, None)?, SplitChoice::Inherit);
        assert_eq!(SplitChoice::parse("off", None, None)?, SplitChoice::Set(SplitSettingV2::Off));

        // MiB / bytes resolver checks.
        assert_eq!(resolve_split_byte_arg(None, Some(64), "split part size")?, Some(64 * MIB));
        assert_eq!(resolve_split_byte_arg(Some(16 * MIB), None, "split part size")?, Some(16 * MIB));
        assert_eq!(resolve_split_byte_arg(None, None, "split part size")?, None);
        assert!(resolve_split_byte_arg(Some(16 * MIB), Some(16), "split part size").is_err());
        assert!(resolve_split_byte_arg(None, Some(u64::MAX), "split part size").is_err());
        Ok(())
    }

    #[test]
    fn custom_split_chunk_size_persists_across_ordinary_wps_and_direct_s3() -> Result<()> {
        use crate::direct_s3_processor_route::{DirectS3RouteConfig, RouteLimitsConfig};
        const MIB: u64 = 1024 * 1024;
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;

        // 1. Ordinary workspace (explorer-split-policy-v2.json)
        let ws = base.join("ord-ws");
        let st = base.join("ord-st");
        security::create_private(&ws)?;
        security::create_private(&st)?;
        fs::create_dir(ws.join("Video"))?;

        let def_setting = match SplitChoice::parse("rclone", Some(512 * MIB), Some(64 * MIB))? {
            SplitChoice::Set(s) => s,
            SplitChoice::Inherit => unreachable!(),
        };
        let s1 = workspace_explorer_policy_set_default_with_storage(
            &ws,
            &st,
            None,
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Off,
                content_crypt: false,
                self_preview: false,
                split: def_setting,
            },
            TriBoolChoice::Off,
            None,
        )?;
        assert_eq!(s1["default"]["split_mode"], "rclone_simple_json");
        assert_eq!(s1["default"]["split_threshold_bytes"], 512 * MIB);
        assert_eq!(s1["default"]["split_part_bytes"], 64 * MIB);

        let s2 = workspace_explorer_policy_set_rule_with_storage(
            &ws,
            &st,
            None,
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 1,
                kind: Kind::Directory,
                path: "Video".into(),
                compression: CompressionChoice::Inherit,
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::parse("openlist", Some(16 * MIB), Some(4 * MIB))?,
            },
            TriBoolChoice::Inherit,
            Some("Video"),
        )?;
        assert_eq!(s2["split_revision"], 2);
        assert_eq!(s2["rules"][0]["split_threshold_bytes"], 16 * MIB);
        assert_eq!(s2["rules"][0]["split_part_bytes"], 4 * MIB);
        assert_eq!(s2["target"]["effective"]["split_threshold_bytes"], 16 * MIB);
        assert_eq!(s2["target"]["effective"]["split_part_bytes"], 4 * MIB);

        // Changing only chunk size bumps split_revision and persists.
        let s3 = workspace_explorer_policy_set_rule_with_storage(
            &ws,
            &st,
            None,
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 2,
                kind: Kind::Directory,
                path: "Video".into(),
                compression: CompressionChoice::Inherit,
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::parse("openlist", Some(64 * MIB), Some(16 * MIB))?,
            },
            TriBoolChoice::Inherit,
            Some("Video"),
        )?;
        assert_eq!(s3["split_revision"], 3);
        let reread = workspace_explorer_policy_get(&ws, &st, Some("Video"))?;
        assert_eq!(reread["default"]["split_threshold_bytes"], 512 * MIB);
        assert_eq!(reread["default"]["split_part_bytes"], 64 * MIB);
        assert_eq!(reread["target"]["effective"]["split_threshold_bytes"], 64 * MIB);
        assert_eq!(reread["target"]["effective"]["split_part_bytes"], 16 * MIB);

        // 2. WPS storage JSON + explorer-split-policy-v2.json
        let wps_ws = base.join("wps-ws");
        let wps_st = base.join("wps-st");
        security::create_private(&wps_ws)?;
        security::create_private(&wps_st)?;
        let wps_cfg = base.join("wps.json");
        fs::write(
            &wps_cfg,
            serde_json::to_vec_pretty(&serde_json::json!({
                "backend": "wps",
                "processor_family":"cloudsync",
                "options": { "drive_id": "drv-chunk" }
            }))?,
        )?;
        let wps_split = match SplitChoice::parse("rclone", Some(256 * MIB), Some(16 * MIB))? {
            SplitChoice::Set(s) => s,
            SplitChoice::Inherit => unreachable!(),
        };
        workspace_explorer_policy_set_default_with_storage(
            &wps_ws,
            &wps_st,
            Some(&wps_cfg),
            ProcessorDefaultEditInput { compression_level: None,
                expected_revision: 0,
                expected_split_revision: 0,
                compression: PCompression::Zstd,
                content_crypt: false,
                self_preview: false,
                split: wps_split,
            },
            TriBoolChoice::Off,
            None,
        )?;
        let wps_got = workspace_explorer_policy_get_with_storage(&wps_ws, &wps_st, Some(&wps_cfg), None)?;
        assert_eq!(wps_got["execution_scope"], "wps_storage_transforms");
        assert_eq!(wps_got["default"]["split_threshold_bytes"], 256 * MIB);
        assert_eq!(wps_got["default"]["split_part_bytes"], 16 * MIB);

        // 3. Direct S3 route
        let s3_ws = base.join("s3-ws");
        let s3_st = base.join("s3-st");
        security::create_private(&s3_ws)?;
        security::create_private(&s3_st)?;
        fs::create_dir(s3_ws.join("Large"))?;
        let s3_cfg = base.join("s3.json");
        fs::write(
            &s3_cfg,
            serde_json::to_vec_pretty(&serde_json::json!({
                "backend": "s3",
                "processor_family":"cloudsync",
                "options": { "bucket": "b", "endpoint": "https://s3.example.test" }
            }))?,
        )?;
        let binding = Binding::new("direct-s3", "chunk-inst", "chunk-root")
            .map_err(|_| anyhow::anyhow!("binding"))?;
        let route = DirectS3RouteConfig {
            schema: 1,
            enabled: true,
            binding: binding.clone(),
            destination_digest: "4".repeat(64),
            repo_id: "1".repeat(64),
            owner_incarnation: "2".repeat(64),
            remote_epoch: "3".repeat(64),
            expected_selection_revision: 0,
            expected_policy_revision: 1,
            expected_split_revision: 0,
            pack_target_bytes: 16 * 1024 * 1024,
            limits: RouteLimitsConfig::standard_large(),
            policy: policy_with_revision(
                &Policy::new(binding.clone(), Effective::default(), vec![])
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
                1,
            )?,
            split: LargeFileSplitPolicyV2::off(binding),
            key_params: None,
            master_key_env: None,
        };
        route.save_atomic(&s3_st)?;
        let s3_upd = workspace_explorer_policy_set_rule_with_storage(
            &s3_ws,
            &s3_st,
            Some(&s3_cfg),
            ProcessorRuleEditInput { compression_level: None,
                expected_revision: 1,
                expected_split_revision: 0,
                kind: Kind::Directory,
                path: "Large".into(),
                compression: CompressionChoice::Inherit,
                content_crypt: TriBoolChoice::Inherit,
                self_preview: TriBoolChoice::Inherit,
                split: SplitChoice::parse("rclone", Some(1024 * MIB), Some(1024 * MIB))?,
            },
            TriBoolChoice::Off,
            Some("Large"),
        )?;
        assert_eq!(s3_upd["target"]["effective"]["split_threshold_bytes"], 1024 * MIB);
        assert_eq!(s3_upd["target"]["effective"]["split_part_bytes"], 1024 * MIB);
        let s3_reloaded = DirectS3RouteConfig::load_if_present(&s3_st)?.expect("route");
        assert_eq!(
            s3_reloaded.split.rules()[0].setting,
            SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                threshold_bytes: 1024 * MIB,
                part_bytes: 1024 * MIB,
            }
        );
        Ok(())
    }

    #[test]
    fn wps_ordinary_data_pack_capabilities_gate_read_vs_writer_gc_hold() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("wps-pack-ws");
        let state = root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        fs::create_dir_all(root.join("Team"))?;
        fs::create_dir_all(&state)?;
        let storage = temp.path().join("wps.json");
        let original = br#"{"backend":"wps","processor_family":"cloudsync","options":{}}"#;
        fs::write(&storage, original)?;
        let db = rusqlite::Connection::open(state.join("wps-sync.db"))?;
        db.execute_batch(
            r#"CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT);
            INSERT INTO wps_meta VALUES ('display_roots_v1','["Team"]');"#,
        )?;
        drop(db);

        let snap = workspace_explorer_policy_get_with_storage(&root, &state, Some(&storage), Some("Team"))?;
        assert_eq!(snap["execution_scope"], "wps_storage_transforms");
        assert_eq!(snap["processor_mask"], 3);
        assert_eq!(snap["pack_experimental"], true);
        assert_eq!(snap["ordinary_data_pack"]["experimental"], true);
        assert_eq!(snap["ordinary_data_pack"]["domain"], "data");
        // The fixture has an ordinary WPS root only, not a registered,
        // catalog-selected packed member route. The adapter's implementation
        // must not make this product snapshot report usable pack hydration.
        assert_eq!(snap["ordinary_data_pack"]["adapter_read_implemented"], true);
        assert_eq!(snap["ordinary_data_pack"]["adapter_hydrate_implemented"], true);
        assert_eq!(snap["ordinary_data_pack"]["read_qualified"], false);
        assert_eq!(snap["ordinary_data_pack"]["hydrate_qualified"], false);
        assert_eq!(snap["ordinary_data_pack"]["read_hold_reason"], "registered_owner_catalog_path_read_route_unqualified");
        assert_eq!(snap["ordinary_data_pack"]["strict_206_range_read"], true);
        assert_eq!(
            snap["ordinary_data_pack"]["max_member_range_bytes"],
            crate::wps::remote_data_pack::DEFAULT_MAX_MEMBER_RANGE_BYTES
        );
        assert_eq!(snap["ordinary_data_pack"]["writer_qualified"], false);
        assert_eq!(snap["ordinary_data_pack"]["atomic_provider_cas"], false);
        assert_eq!(snap["ordinary_data_pack"]["gc_qualified"], false);
        assert_eq!(snap["split_execution_active"], false);
        assert_eq!(snap["split_execution_scope"], "configuration_only");

        // Desktop edit attempting to enable WPS Data Pack writer MUST fail with explicit HOLD.
        let pack_default = ProcessorDefaultEditInput {
            compression_level: None,
            expected_revision: 0,
            expected_split_revision: 0,
            compression: PCompression::Off,
            content_crypt: false,
            self_preview: false,
            split: SplitSettingV2::Off,
        };
        let err = desktop_set_default(
            &root,
            &state,
            Some(&storage),
            pack_default,
            TriBoolChoice::On,
            Some("Team"),
            Some(DesktopEdit { wps_key_ready: None }),
        )
        .expect_err("WPS Data Pack writer must HOLD");
        assert!(
            err.to_string().contains("HOLD"),
            "expected explicit HOLD error, got: {err}"
        );
        assert_eq!(fs::read(&storage)?.as_slice(), original);

        // Original recovery tracking also retains the product route HOLD;
        // adapter implementation is not a policy/owner qualification.
        let tracking_storage = temp.path().join("wps-tracking.json");
        fs::write(
            &tracking_storage,
            br#"{"backend":"wps","processor_family":"cloudsync","options":{"track_original_recovery":"true"}}"#,
        )?;
        let tracking_snap = workspace_explorer_policy_get_with_storage(
            &root,
            &state,
            Some(&tracking_storage),
            Some("Team"),
        )?;
        assert_eq!(tracking_snap["ordinary_data_pack"]["adapter_read_implemented"], true);
        assert_eq!(tracking_snap["ordinary_data_pack"]["adapter_hydrate_implemented"], true);
        assert_eq!(tracking_snap["ordinary_data_pack"]["read_qualified"], false);
        assert_eq!(tracking_snap["ordinary_data_pack"]["hydrate_qualified"], false);
        assert_eq!(tracking_snap["ordinary_data_pack"]["writer_qualified"], false);
        assert_eq!(tracking_snap["ordinary_data_pack"]["gc_qualified"], false);
        Ok(())
    }
}
