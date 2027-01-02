//! The binding of a processor policy to one physical workspace and its state, and
//! the first policy that a new registration writes there.
use cloudsync_base::processor_policy::{Compression as PCompression, Effective, Kind, NameMode, Patch, Policy, Rule};
use cloudsync_base::allow_roots::Binding;
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
#[doc(hidden)] pub const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
#[cfg(windows)]
#[doc(hidden)] pub const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
#[cfg(windows)]
#[doc(hidden)] pub fn is_cloud_filter_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)] pub enum ReparsePolicy {
    Reject,
    CloudPlaceholder,
    LocalExcludedPlaceholder,
}
#[cfg(windows)]
#[doc(hidden)] pub fn inspect_ordinary_path_handle(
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
#[doc(hidden)] pub fn inspect_ordinary_path_handle(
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
#[doc(hidden)] pub fn validate_ordinary_workspace_root(workspace_root: &Path) -> Result<(PathBuf, String)> {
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
#[doc(hidden)] pub fn is_allowed_ordinary_state_layout(root_canon: &Path, state_canon: &Path) -> bool {
    cloudsync_base::workspace_paths::validate_ordinary_state_layout(root_canon, state_canon).is_ok()
}
#[doc(hidden)] pub fn validate_ordinary_state_dir(
    root_canon: &Path,
    state_dir: &Path,
    create_if_missing: bool,
) -> Result<(PathBuf, String, bool)> {
    let is_reserved_internal_path = |state_path: &Path| -> bool {
        let expected = root_canon.join(cloudsync_base::model::WORK).join(cloudsync_base::model::INTERNAL_INDEX);
        state_path
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
    };
    let owned_internal_allowed = |state_path: &Path| -> bool {
        is_reserved_internal_path(state_path) && crate::cloud::owned_root(root_canon).unwrap_or(false)
    };
    let check_internal_work_parent = |state_path: &Path| -> Result<()> {
        let work_dir = root_canon.join(cloudsync_base::model::WORK);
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
            let proposed = cloudsync_base::model::proposed_path(state_dir)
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
#[doc(hidden)] pub fn with_levels(mut policy: Policy, levels: wps365_sdk::transform::WriteLevels) -> Result<Policy> {
    policy.levels = levels;
    policy.checked().map_err(|e| anyhow::anyhow!("invalid compression levels: {e}"))
}
#[doc(hidden)] pub fn wps_write_levels(options:&BTreeMap<String,String>, compression:PCompression) -> Result<wps365_sdk::transform::WriteLevels> {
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
#[doc(hidden)] pub fn seed_policy_from_wps_options(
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
/// Read-only physical policy scope, with the exact same native qualification
/// as sync startup. A Binding is an identity projection, not write authority.
#[doc(hidden)] pub fn qualified_workspace_policy_binding(root:&Path,state:&Path)->Result<(PathBuf,Binding)>{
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
#[cfg(windows)]
#[doc(hidden)] pub fn initial_ordinary_policy_draft(binding:Binding,config:&cloudsync_store::remote_store::Config)->Result<(Policy,bool)>{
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
#[doc(hidden)] pub fn verify_pristine_fresh_checksum_policy(tx:&rusqlite::Transaction<'_>,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config,seed:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;
    ensure!(state==w.state&&config.cloudsync_checksum_compatibility_seed==Some(seed),"fresh checksum owner/seed differs");
    let (policy,key_ready)=initial_ordinary_policy_draft(binding,config)?;
    crate::workspace_policy_state::verify_pristine_fresh_checksum_bundle(tx,w,&policy,key_ready,seed)
}
/// Actual fresh family owner only; config seed is never read by the runtime
/// policy writer or applied on registered restart.
#[cfg(windows)]
#[doc(hidden)] pub fn seed_fresh_checksum_policy(tx:&rusqlite::Transaction<'_>,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config,seed:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;
    ensure!(state==w.state&&config.cloudsync_checksum_compatibility_seed==Some(seed),"fresh checksum owner/seed differs");
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    let (policy,key_ready)=initial_ordinary_policy_draft(binding,config)?;
    crate::workspace_policy_state::seed_fresh_checksum_bundle(tx,w,policy,key_ready,seed)
}
