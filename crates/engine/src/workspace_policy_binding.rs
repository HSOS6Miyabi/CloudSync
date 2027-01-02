//! The binding of a processor policy to one physical workspace and its state, and
//! the first policy that a new registration writes there.
use cloudsync_base::processor_policy::{Compression as PCompression, Effective, Kind, NameMode, Patch, Policy, Rule};
use cloudsync_base::allow_roots::Binding;
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use cloudsync_formats::large_file_chunk_policy::SplitSettingV2;
#[cfg(windows)] use cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2;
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
/// Sync startup already holds the actual Workspace owner. Import only its
/// qualified legacy policy; do not turn a lost/corrupt state into policy off.
#[doc(hidden)] pub fn load_workspace_policy_for_bound_owner(root:&Path,state:&Path)->Result<Option<crate::workspace_policy_state::ExplorerProcessorPolicyConfig>>{
    let (state,binding)=qualified_workspace_policy_binding(root,state)?;
    Ok(crate::workspace_policy_state::load_pair_for_owner(&state,&binding)?.0)
}
/// Explicit generation-zero initial ordinary policy metadata. No external
/// configuration rewrite, no history/recycle activation or group mutation.
#[cfg(windows)]
#[doc(hidden)] pub fn initialize_owned_ordinary_policy(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str)->Result<serde_json::Value>{
    verified.verify_workspace(w,config)?;config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    ensure!(authenticated_scope.len()==64&&cloudsync_base::model::valid_hash(authenticated_scope),"actual authenticated scope unavailable");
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
#[doc(hidden)] pub fn qualification_current_owner_seal(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand)->Result<[u8;32]>{
    command.validate_wire()?;
    ensure!(matches!(&command.edit,crate::owner_control_ipc::PolicyEditWire::Qualification{..}),"explicit qualification command required");
    qualification_owner_revision_seal(w,verified,storage,config,authenticated_scope,(command.expected_control_generation,command.expected_revision,command.expected_split_revision))
}
/// Read-only owner readiness correlation, also usable for a queued UI Observe.
/// A good seal is not a token, qualification or permission to perform a probe.
#[cfg(windows)]
#[doc(hidden)] pub struct OwnedManagementPolicySnapshot{
 policy:crate::workspace_policy_state::ExplorerProcessorPolicyConfig,
 split:Option<cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2>,
 seal:[u8;32],
 authenticated_scope:String,
 config_seal:[u8;32],
}
#[cfg(windows)]
impl OwnedManagementPolicySnapshot{
 pub fn policy(&self)->&crate::workspace_policy_state::ExplorerProcessorPolicyConfig{&self.policy}
 pub fn split(&self)->Option<&cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2>{self.split.as_ref()}
 pub fn revisions(&self)->(u64,u64,u64){(self.policy.control_generation,self.policy.policy.revision(),self.split.as_ref().map_or(0,|p|p.revision()))}
 pub fn seal(&self)->[u8;32]{self.seal}
 /// Derive only the exact next metadata-only owner generation from the
 /// already measured native config. The SQL CAS independently checks actual
 /// current old/new rows and physical owner; this seal grants no authority.
 pub fn resulting_policy_seal(&self,next:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig)->Result<[u8;32]>{
    ensure!(next.control_generation==self.policy.control_generation.checked_add(1).context("owner generation exhausted")?
        &&next.policy.binding()==self.policy.policy.binding()&&next.policy.revision()==self.policy.policy.revision()
        &&next.key_ready==self.policy.key_ready,"resulting metadata-only policy generation differs");
    let digest=cloudsync_base::processor_policy::ManagedWriteRecipe::policy_digest(&next.policy).map_err(|e|anyhow::anyhow!("resulting policy digest: {e}"))?;
    ensure!(digest==next.policy_digest,"resulting full policy digest differs");
    owner_management_policy_seal(&self.authenticated_scope,next,self.revisions().2,self.config_seal)
 }
}
/// One qualified owner snapshot for an explicit control request or the active
/// management branch. It verifies full current policy digest and actual
/// native configuration, but cannot mint runtime admission or mutation.
#[cfg(windows)]
#[doc(hidden)] pub fn observe_owned_management_policy_snapshot(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str)->Result<OwnedManagementPolicySnapshot>{
    verified.verify_workspace_readonly(w,config)?;
    ensure!(cloudsync_base::model::valid_hash(authenticated_scope),"actual authenticated scope unavailable");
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
#[doc(hidden)] pub fn service_owned_checksum_preference(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
 storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand)->crate::owner_control_ipc::PolicyResult{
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
#[doc(hidden)] pub fn owner_management_policy_seal(authenticated_scope:&str,policy:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,split_revision:u64,config_seal:[u8;32])->Result<[u8;32]>{
    let raw=serde_json::to_vec(&(authenticated_scope,&policy.policy_digest,policy.control_generation,policy.policy.revision(),split_revision,config_seal))?;
    let mut h=blake3::Hasher::new_derive_key("CloudSync qualification current owner seal v1");h.update(&raw);Ok(*h.finalize().as_bytes())
}
#[cfg(windows)]
#[doc(hidden)] pub fn qualification_owner_revision_seal(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str,revisions:(u64,u64,u64))->Result<[u8;32]>{
    ensure!(revisions.0>0&&revisions.1>0,"qualification requires a current positive owner policy");
    let snapshot=observe_owned_management_policy_snapshot(w,verified,storage,config,authenticated_scope)?;
    ensure!(snapshot.revisions()==revisions,"current owner generation changed; preview held");
    Ok(snapshot.seal())
}
/// Actual owner only, current provider advertisement is not qualification.
#[cfg(windows)]
#[doc(hidden)] pub fn observe_owned_remote_management_unqualified(w:&cloudsync_base::model::Workspace,verified:&crate::processor_family_gate::VerifiedProcessorFamily,
    storage:&Path,config:&cloudsync_store::remote_store::Config,authenticated_scope:&str,command:&crate::owner_control_ipc::PolicyEditCommand,
    native_recycle:cloudsync_base::remote_recycle::RecycleAdvertisement,native_history:cloudsync_base::remote_history::HistoryTransportAdvertisement,
)->Result<crate::owner_control_ipc::PolicyResult>{
    use crate::owner_control_ipc::{PolicyEditWire,HistoryEditWire,RecycleEditWire,PolicyResult};
    use cloudsync_base::{remote_history as h,remote_recycle as r};
    let history=matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe});
    ensure!(history||matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::Observe}),"only current observation connected");
    command.validate_wire()?;verified.verify_workspace_readonly(w,config)?;
    let scope=*blake3::Hash::from_hex(authenticated_scope)?.as_bytes();
    let (state,binding)=qualified_workspace_policy_binding(&w.root,&w.state)?;ensure!(state==w.state,"actual policy state differs");
    let same_config=|current:&cloudsync_store::remote_store::Config| current.processor_family==config.processor_family&&current.backend==config.backend&&current.restic_native_compression==config.restic_native_compression&&current.restic_repository_format==config.restic_repository_format&&current.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed&&current.options==config.options&&current.credentials==config.credentials;
    ensure!(same_config(&cloudsync_store::remote_store::Config::read(storage)?),"storage configuration changed before observation");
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
    verified.verify_workspace_readonly(w,config)?;ensure!(same_config(&cloudsync_store::remote_store::Config::read(storage)?),"storage configuration changed during observation");
    if history{Ok(PolicyResult::HistoryObserved{snapshot:serde_json::json!({"current":{"history_enabled":enabled,"history_max_versions":limit,"history_strategy":strategy,"history_recent_delete_seconds":recent_seconds},"status":hs,"recent_reactivation_status":recent,"native_history_protocol":native_history.native_history_protocol,"expected_control_generation":generation,"expected_revision":revision,"expected_split_revision":split_revision,"history_inventory_qualified":false,"initial_policy_seed_supported":initial_policy_seed_supported})})}
    else{Ok(PolicyResult::RecycleObserved{snapshot:serde_json::json!({"current":{"recycle_enabled":recycle_enabled,"recycle_strategy":recycle_strategy,"recycle_retention":recycle_retention,"recycle_delete_delay_seconds":delay},"status":rs,"recent_reactivation_status":recent,"history_recent_delete_seconds":recent_seconds,"expected_control_generation":generation,"expected_revision":revision,"expected_split_revision":split_revision,"recycle_inventory_qualified":false,"initial_policy_seed_supported":initial_policy_seed_supported})})}
}
#[doc(hidden)] pub fn mask_from_policy_and_split(eff: Effective, split: SplitSettingV2) -> u32 {
    let mut mask = 0u32;
    if eff.content_crypt {
        mask |= cloudsync_base::storage_transforms::BADGE_CRYPT;
    }
    if eff.compress != PCompression::Off {
        mask |= cloudsync_base::storage_transforms::BADGE_COMPRESS;
    }
    if eff.pack {
        mask |= cloudsync_base::storage_transforms::BADGE_PACK;
    }
    if eff.self_preview {
        mask |= cloudsync_base::storage_transforms::BADGE_PREVIEW;
    }
    if !matches!(split, SplitSettingV2::Off) {
        mask |= cloudsync_base::storage_transforms::BADGE_SPLIT;
    }
    mask
}
