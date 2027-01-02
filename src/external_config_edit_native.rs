//! Windows ordinary external configuration publication. The shared journal
//! reserves before create-new stage; no-clobber handle-relative rename retires
//! old bytes then publishes new bytes. Any unknown object or crash is HOLD.
//! This is only for an explicit actual workspace owner, never upload payload.
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};
use std::os::windows::{fs::{OpenOptionsExt,MetadataExt},io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::*;
use crate::{external_config_edit::{self as journal,FileSeal,Reservation,Prepared,CONFIG_CAP},model,remote_store::Config,processor_family_gate::VerifiedProcessorFamily};

/// Actual app-owned repair publication; base only plans an uncommitted candidate.
pub(crate) fn auto_repair_storage_config_owned(storage_path:&Path,workspace:&model::Workspace,
    verified:&VerifiedProcessorFamily,config:&mut Config,authenticated_scope:&str)->Result<Vec<cloudsync_base::sync_autorepair::ConfigRepair>>{
    verified.verify_workspace(workspace,config)?;
    let (candidate,repairs)=cloudsync_base::sync_autorepair::plan_storage_config_repair(storage_path,&workspace.state,config)?;
    if repairs.is_empty(){return Ok(repairs)}
    publish_owned(storage_path,workspace,verified,config,&candidate,authenticated_scope)?;
    *config=candidate;
    let fields=repairs.iter().map(|r|format!("{}={}",r.field,r.action)).collect::<Vec<_>>().join(",");
    crate::sync_protocol::emit_auto_repair("config-options","repaired",true,&fields);
    Ok(repairs)
}

fn b3(bytes:&[u8])->String{blake3::hash(bytes).to_hex().to_string()}
fn present(path:&Path)->Result<bool>{match fs::symlink_metadata(path){Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
fn physical(file:&File,directory:bool)->Result<String>{
    model::ordinary_handle_identity(file,directory)?;
    let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,
        (&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16],"external configuration physical identity unavailable");
    Ok(format!("{:016x}:{}",id.VolumeSerialNumber,hex::encode(id.FileId.Identifier)))
}
fn parent(path:&Path)->Result<File>{
    let f=crate::managed_local_security::wps_replace_directory_lease(path)?;
    crate::managed_local_security::locked_path_matches(&f,path)?;
    ensure!(f.metadata()?.file_attributes()&0x400==0,"external config parent is not ordinary");
    Ok(f)
}
fn parent_acl(file:&File)->Result<String>{crate::managed_local_security::wps_replace_directory_acl(file)}
fn acl(file:&File)->Result<String>{crate::managed_local_security::acl_fingerprint_handle(file)}
fn read_handle(path:&Path,delete:bool)->Result<File>{
    let m=fs::symlink_metadata(path)?;
    ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()<=CONFIG_CAP,"external config not bounded");
    let access=FILE_READ_DATA|FILE_READ_ATTRIBUTES|READ_CONTROL|if delete{DELETE}else{0};
    let f=OpenOptions::new().access_mode(access).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    ensure!(f.metadata()?.file_attributes()&(0x400|0x40|0x1000|0x40000|0x100000|0x400000)==0,
        "external config is not an ordinary resident single-link file");
    physical(&f,false)?;crate::managed_local_security::locked_path_matches(&f,path)?;Ok(f)
}
fn capture(path:&Path,delete:bool)->Result<(File,FileSeal,zeroize::Zeroizing<Vec<u8>>)>{
    let mut f=read_handle(path,delete)?;let native_id=physical(&f,false)?;let acl=acl(&f)?;
    let before=f.metadata()?;
    let mut bytes=zeroize::Zeroizing::new(Vec::new());(&mut f).take(CONFIG_CAP+1).read_to_end(&mut *bytes)?;
    let after=f.metadata()?;let current=read_handle(path,false)?;
    ensure!(!bytes.is_empty()&&bytes.len() as u64==before.len()&&before.len()<=CONFIG_CAP&&before.len()==after.len()
        &&before.modified()?==after.modified()?&&physical(&f,false)?==native_id&&physical(&current,false)?==native_id
        &&crate::managed_local_security::acl_fingerprint_handle(&f)?==acl
        &&crate::managed_local_security::acl_fingerprint_handle(&current)?==acl,"external config changed during capture");
    let seal=FileSeal{native_id,bytes:bytes.len() as u64,b3:b3(&bytes),acl};
    Ok((f,seal,bytes))
}
fn same(a:&Config,b:&Config)->bool{
    a.backend==b.backend&&a.processor_family==b.processor_family&&a.restic_native_compression==b.restic_native_compression&&a.restic_repository_format==b.restic_repository_format&&a.cloudsync_checksum_compatibility_seed==b.cloudsync_checksum_compatibility_seed
        &&a.options==b.options&&a.credentials==b.credentials
}
fn parse(raw:&[u8])->Result<Config>{Ok(serde_json::from_slice(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw))?)}
/// A bounded configuration identity correlation seal. No raw config or
/// credential is returned or persisted. The existing owner must reobserve
/// this seal at confirmation; it is not external mutation authorization.
pub(crate) fn observe_qualification_config_seal(path:&Path,w:&model::Workspace,verified:&VerifiedProcessorFamily,before:&Config)->Result<[u8;32]>{
    verified.verify_workspace_readonly(w,before)?;
    let path=canonical_target(path)?;ensure!(!path.starts_with(&w.root),"qualification config cannot be workspace payload");
    let folder=path.parent().context("qualification config parent unavailable")?;
    let dir=parent(folder)?;let parent_id=physical(&dir,true)?;let parent_acl_digest=parent_acl(&dir)?;
    let (_,seal,raw)=capture(&path,false)?;ensure!(same(&parse(&raw)?,before),"qualification config differs from admitted value");
    let again=parent(folder)?;ensure!(physical(&again,true)?==parent_id&&parent_acl(&again)?==parent_acl_digest,"qualification config parent changed");
    verified.verify_workspace_readonly(w,before)?;
    let mut h=blake3::Hasher::new_derive_key("CloudSync qualification configuration seal v1");
    let encoded=serde_json::to_vec(&(seal,parent_id,parent_acl_digest))?;h.update(&encoded);Ok(*h.finalize().as_bytes())
}
fn canonical_target(path:&Path)->Result<PathBuf>{
    let parent=path.parent().context("external config parent missing")?.canonicalize()?;
    let expected=parent.join(path.file_name().context("external config leaf missing")?);
    ensure!(path.canonicalize()?==expected,"external config aliases another object");Ok(expected)
}
fn exact_parent(path:&Path,parent_handle:&File,r:&Reservation)->Result<()>{
    crate::managed_local_security::locked_path_matches(parent_handle,path)?;
    let now=parent(path)?;
    ensure!(physical(parent_handle,true)?==r.parent_native&&physical(&now,true)?==r.parent_native
        &&parent_acl(parent_handle)?==r.parent_acl&&parent_acl(&now)?==r.parent_acl,"external config parent changed");
    Ok(())
}
fn names(target:&Path,r:&Reservation)->Result<(PathBuf,PathBuf)>{
    let dir=target.parent().context("external config parent missing")?;
    Ok((dir.join(format!(".cs-config-edit-{}.pending",r.operation)),dir.join(format!(".cs-config-edit-{}.retired",r.operation))))
}
fn stage(target:&Path,parent_handle:&File,r:&Reservation,next:&[u8])->Result<Prepared>{
    let folder=target.parent().context("external config parent missing")?;exact_parent(folder,parent_handle,r)?;
    let (_old,observed,_)=capture(target,false)?;ensure!(observed==r.old,"external config changed before staging");
    let (pending,retired)=names(target,r)?;
    ensure!(!present(&pending)?&&!present(&retired)?,"external configuration generation names occupied");
    let mut candidate=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).create_new(true).open(&pending)?;
    ensure!(candidate.metadata()?.len()==0&&candidate.metadata()?.file_attributes()&(0x400|0x40|0x1000|0x40000|0x100000|0x400000)==0
        &&acl(&candidate)?==r.old.acl,"external stage inherited security differs; empty evidence retained");
    let id=physical(&candidate,false)?;crate::managed_local_security::locked_path_matches(&candidate,&pending)?;
    candidate.write_all(next)?;candidate.flush()?;candidate.sync_all()?;
    let (_,actual,raw)=capture(&pending,false)?;
    ensure!(actual.native_id==id&&actual.acl==r.old.acl&&raw.as_slice()==next,"external stage readback differs");
    exact_parent(folder,parent_handle,r)?;model::sync_dir(folder)?;
    Ok(Prepared{expected:r.clone(),next:actual})
}
fn rename_exact(from:&Path,to:&Path,expected:&FileSeal,lease:&File,r:&Reservation)->Result<()>{
    let folder=from.parent().context("external source parent missing")?;
    ensure!(from.parent()==to.parent()&&!present(to)?,"external config target occupied; retained");
    exact_parent(folder,lease,r)?;
    let (file,actual,_)=capture(from,true)?;ensure!(&actual==expected,"external config file changed; retained");
    let f_id=crate::managed_local_security::locked_id(&file)?;
    let p_id=model::ordinary_handle_identity(lease,true)?;
    crate::managed_local_security::rename_into_verified_directory(&file,lease,to.file_name().context("external target missing")?,
        &f_id,&expected.acl,&p_id,Some(&r.parent_acl))?;
    ensure!(!present(from)?&&physical(&file,false)?==expected.native_id&&capture(to,false)?.1==*expected,"external config rename not confirmed");
    exact_parent(folder,lease,r)?;model::sync_dir(folder)?;Ok(())
}
/// Initial owned repair only. Prior pending/unknown evidence never implicitly
/// resumes or authorizes mutation. Native provider adapter must supply actual
/// authenticated scope digest (not a user option or generic alias).
/// DB-only seed with exact held config identity and ACL proof before commit.
/// An unrelated config writer is not authorized; a postcommit drift yields
/// unknown/re-observe, never an automatic rollback of the durable generation.
pub(crate) fn publish_owned_initial_policy_metadata(path:&Path,w:&model::Workspace,verified:&VerifiedProcessorFamily,before:&Config,
    authenticated_scope:&str,policy:crate::processor_policy::Policy,key_ready:bool)->Result<()>{
    verified.verify_workspace(w,before)?;
    ensure!(authenticated_scope.len()==64&&model::valid_hash(authenticated_scope),"initial owner scope unavailable");
    let path=canonical_target(path)?;ensure!(!path.starts_with(&w.root),"policy config cannot be workspace payload");
    let folder=path.parent().context("initial configuration parent unavailable")?;
    let dir=parent(folder)?;let parent_id=physical(&dir,true)?;let parent_acl_digest=parent_acl(&dir)?;
    let (held,seen,raw)=capture(&path,false)?;ensure!(same(&parse(&raw)?,before),"initial config differs from admitted value");
    let mut c=crate::workspace_policy_state::open_initial_pair_for_owned_seed(w)?;
    let tx=c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    crate::workspace_policy_state::insert_initial_pair(&tx,w,policy,key_ready)?;
    let check=||->Result<()>{let (current,seal,raw)=capture(&path,false)?;
        ensure!(seal==seen&&physical(&held,false)?==seal.native_id&&physical(&current,false)?==seal.native_id&&same(&parse(&raw)?,before),"initial configuration changed");
        let actual_parent=parent(folder)?;
        ensure!(physical(&dir,true)?==parent_id&&physical(&actual_parent,true)?==parent_id&&parent_acl(&dir)?==parent_acl_digest&&parent_acl(&actual_parent)?==parent_acl_digest,"initial config parent changed");
        w.require_exclusive_owner()?;w.verify()?;Ok(())};
    check()?;verified.verify_workspace(w,before)?;tx.commit()?;check()?;Ok(())
}
pub(crate) fn publish_owned(path:&Path,w:&model::Workspace,verified:&VerifiedProcessorFamily,
    before:&Config,after:&Config,authenticated_scope:&str)->Result<()>{
    verified.verify_workspace(w,before)?;verified.require_config(after)?;
    ensure!(before.processor_family==after.processor_family&&before.backend==after.backend
        &&before.credentials==after.credentials&&before.restic_native_compression==after.restic_native_compression&&before.restic_repository_format==after.restic_repository_format&&before.cloudsync_checksum_compatibility_seed==after.cloudsync_checksum_compatibility_seed,
        "external repair cannot change immutable processor or credentials");
    ensure!(authenticated_scope.len()==64&&authenticated_scope.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x)),
        "actual authenticated configuration scope unavailable");
    // Only a finite, nonpolicy tuning subset is admitted in this first shared
    // writer. Any key/route/transform/account/policy change must wait for the
    // corresponding bundle intent rather than bypassing it.
    const TUNING:[&str;4]=["check_seconds","multipart_part_mib","multipart_concurrency","check_remote_seconds"];
    ensure!(before.options.keys().chain(after.options.keys()).all(|k|before.options.get(k)==after.options.get(k)||TUNING.contains(&k.as_str())),
        "external repair requires policy-aware writer; retained");
    let target=canonical_target(path)?;
    ensure!(!target.starts_with(&w.root),"external repair cannot operate on workspace payload tree");
    let folder=target.parent().context("external config parent missing")?;
    let lease=parent(folder)?;let parent_native=physical(&lease,true)?;let parent_acl=parent_acl(&lease)?;
    let (_old,old,raw)=capture(&target,false)?;
    ensure!(same(&parse(&raw)?,before),"external config changed since owner admission");
    let next=zeroize::Zeroizing::new(serde_json::to_vec_pretty(after)?);
    ensure!(same(&parse(&next)?,after),"external config candidate readback invalid");
    let digest=after.destination_fingerprint()?;
    let owner_digest=b3(&serde_json::to_vec(&("external-config-edit-v1",model::ordinary_directory_full_identity(&w.root)?,
        model::ordinary_directory_full_identity(&w.state)?,after.processor_family,&digest,authenticated_scope))?);
    let r=Reservation{operation:model::new_id(),owner_digest,path_digest:b3(target.as_os_str().as_encoded_bytes()),
        parent_native,parent_acl,old,new_len:next.len() as u64,new_b3:b3(&next)};
    let mut c=crate::workspace_policy_state::open_owned_workspace_state(w,false)?.context("external config owner state authority absent")?;
    // After reserving, generic owner loading intentionally HOLDs. Continue
    // only within this already verified exclusive owner and exact receipt.
    w.require_exclusive_owner()?;journal::reserve(&mut c,&r)?;
    let prepared=stage(&target,&lease,&r,&next)?;journal::prepare(&mut c,&prepared)?;
    let (pending,retired)=names(&target,&r)?;
    w.require_exclusive_owner()?;
    rename_exact(&target,&retired,&r.old,&lease,&r)?;
    rename_exact(&pending,&target,&prepared.next,&lease,&r)?;
    let (_,new_seal,new_raw)=capture(&target,false)?;
    let (_,retired_seal,_)=capture(&retired,false)?;
    ensure!(same(&parse(&new_raw)?,after)&&!present(&pending)?,"external configuration final readback differs");
    exact_parent(folder,&lease,&r)?;w.require_exclusive_owner()?;
    journal::settle(&mut c,&prepared,&new_seal,&retired_seal)?;
    // Retained original is the configuration backup, not a second copied file.
    // No path-only cleanup: its durable receipt supports later explicit recovery.
    Ok(())
}

/// Bounded metadata only; never an ordinary upload source. A successful
/// CREATE_NEW has one native inode and independently verified bytes/ACL.
fn create_initial_metadata(path:&Path,bytes:&[u8])->Result<FileSeal>{
    ensure!(!bytes.is_empty()&&bytes.len()as u64<=CONFIG_CAP,"initial metadata exceeds bound");
    let mut file=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).create_new(true).open(path)?;
    ensure!(file.metadata()?.len()==0&&file.metadata()?.file_attributes()&(0x400|0x40|0x1000|0x40000|0x100000|0x400000)==0,"initial metadata stage not ordinary");
    let native=physical(&file,false)?;let security=acl(&file)?;crate::managed_local_security::locked_path_matches(&file,path)?;
    file.write_all(bytes)?;file.flush()?;file.sync_all()?;
    let(_,actual,raw)=capture(path,false)?;
    ensure!(actual.native_id==native&&actual.acl==security&&raw.as_slice()==bytes,"initial metadata stage changed");Ok(actual)
}

fn initial_route_owner_digest(w:&model::Workspace,route:&crate::direct_s3_processor_route::DirectS3RouteConfig,
    authenticated_scope:&str,original_digest:&str)->Result<String>{
    Ok(b3(&serde_json::to_vec(&("CS/P6/initial-route-publication/v1",model::ordinary_directory_full_identity(&w.root)?,
        model::ordinary_directory_full_identity(&w.state)?,authenticated_scope,original_digest,route.binding.clone(),route.repo_id.as_str(),route.owner_incarnation.as_str(),route.remote_epoch.as_str()))?))
}
/// Reconnect only after actual remote OWNER authentication. This checks
/// immutable receipt scope and actual expected path; current complete policy is
/// independently verified by the caller. A legitimate subsequent catalog or
/// checksum projection may change file bytes/ID, but not its native parent.
pub(crate) fn verify_initial_route_receipt(w:&model::Workspace,authenticated_scope:&str,
    route:&crate::direct_s3_processor_route::DirectS3RouteConfig,p:&journal::InitialRoutePrepared)->Result<(String,String)>{
    use crate::direct_s3_processor_route::{DirectS3RouteConfig,DIRECT_S3_ROUTE_STATE_DIR};
    let target=DirectS3RouteConfig::config_path(&w.state);let catalog=w.state.join(DIRECT_S3_ROUTE_STATE_DIR).join("committed-catalog.json");
    let r=&p.expected;
    w.require_exclusive_owner()?;w.verify()?;
    let lease=parent(&w.state)?;
    ensure!(r.owner_digest==initial_route_owner_digest(w,route,authenticated_scope,&r.policy.original_digest)?
        &&r.path_digest==b3(target.as_os_str().as_encoded_bytes())&&r.catalog_path_digest==b3(catalog.as_os_str().as_encoded_bytes())
        &&physical(&lease,true)?==r.parent_native&&parent_acl(&lease)?==r.parent_acl,
        "positive initial route receipt belongs to different owner/path; HOLD");
    Ok((p.catalog_parent_native.clone(),p.catalog_parent_acl.clone()))
}

/// Exact no-clobber native initial route creation. Only the actual confirmed
/// Direct writer owner can call this: `current` repeatedly authenticates its
/// native original index, remote OWNER, and empty remote layout without
/// consulting generic policy readers (which correctly HOLD once reserved).
/// The qualification callback executes only AFTER a durable reservation, not
/// during preview; unknown probe/creation outcomes never allow Raw fallback.
pub(crate) fn publish_owned_initial_route(w:&model::Workspace,verified:&VerifiedProcessorFamily,
    storage_path:&Path,config:&Config,authenticated_scope:&str,original_digest:&str,
    route:&mut crate::direct_s3_processor_route::DirectS3RouteConfig,
    current:impl Fn()->Result<()>,qualify:impl FnOnce()->Result<crate::remote_store::direct_s3_pack_split::DirectBackendMatrixRow>)
    ->Result<(crate::remote_store::direct_s3_pack_split::DirectBackendMatrixRow,journal::InitialRoutePrepared)>{
    use crate::direct_s3_processor_route::{DirectS3RouteConfig,P6SessionCatalogAdapter,DIRECT_S3_ROUTE_STATE_DIR};
    w.require_exclusive_owner()?;verified.verify_workspace(w,config)?;
    ensure!(config.backend=="s3"&&model::valid_hash(authenticated_scope)&&model::valid_hash(original_digest)&&route.enabled,"initial route requires actual S3 owner and exact original marker");
    current()?;
    // Exact current common policy, with the explicitly selected route draft.
    // No policy mutation or creation yet, and no storage config rewrite.
    let owner=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
    let(transition,next)=crate::workspace_policy_state::prepare_initial_route_promotion_policy(w,&owner,route,original_digest)?;
    route.validate()?;
    let storage=canonical_target(storage_path)?;ensure!(!storage.starts_with(&w.root),"storage config aliases user payload");
    let storage_folder=storage.parent().context("storage config parent unavailable")?;
    let storage_parent=parent(storage_folder)?;let storage_parent_id=physical(&storage_parent,true)?;let storage_parent_acl=parent_acl(&storage_parent)?;
    let(storage_held,storage_seal,storage_raw)=capture(&storage,false)?;
    ensure!(same(&parse(&storage_raw)?,config),"actual storage config changed");
    let check=||->Result<()>{
        w.require_exclusive_owner()?;w.verify()?;current()?;
        let fresh_parent=parent(storage_folder)?;let(_,seen,raw)=capture(&storage,false)?;
        ensure!(seen==storage_seal&&physical(&storage_held,false)?==seen.native_id&&same(&parse(&raw)?,config)
            &&physical(&fresh_parent,true)?==storage_parent_id&&physical(&storage_parent,true)?==storage_parent_id
            &&parent_acl(&fresh_parent)?==storage_parent_acl&&parent_acl(&storage_parent)?==storage_parent_acl,"actual storage config/parent changed");Ok(())
    };
    let target=DirectS3RouteConfig::config_path(&w.state);let catalog_root=w.state.join(DIRECT_S3_ROUTE_STATE_DIR);
    let catalog_path=catalog_root.join("committed-catalog.json");
    ensure!(target.parent()==Some(w.state.as_path())&&target!=storage&&catalog_root.parent()==Some(w.state.as_path())
        &&!present(&target)?&&!present(&catalog_root)?,"initial route/catalog generation already exists or is unknown; HOLD");
    let lease=parent(&w.state)?;let parent_native=physical(&lease,true)?;let parent_acl_digest=parent_acl(&lease)?;
    let route_raw=zeroize::Zeroizing::new(serde_json::to_vec_pretty(route)?);
    let catalog_raw=P6SessionCatalogAdapter::initial_catalog_bytes(route)?;
    let r=journal::InitialRouteReservation{operation:model::new_id(),owner_digest:initial_route_owner_digest(w,route,authenticated_scope,original_digest)?,
        path_digest:b3(target.as_os_str().as_encoded_bytes()),catalog_path_digest:b3(catalog_path.as_os_str().as_encoded_bytes()),
        parent_native,parent_acl:parent_acl_digest,new_len:route_raw.len()as u64,new_b3:b3(&route_raw),
        catalog_len:catalog_raw.len()as u64,catalog_b3:b3(&catalog_raw),policy:transition};
    let exact_state=||->Result<()>{
        crate::managed_local_security::locked_path_matches(&lease,&w.state)?;let now=parent(&w.state)?;
        ensure!(physical(&lease,true)?==r.parent_native&&physical(&now,true)?==r.parent_native&&parent_acl(&lease)?==r.parent_acl&&parent_acl(&now)?==r.parent_acl,"initial route state parent changed");Ok(())
    };
    let pending=w.state.join(format!(".cs-config-edit-{}.pending",r.operation));
    let retired=w.state.join(format!(".cs-config-edit-{}.retired",r.operation));
    ensure!(!present(&pending)?&&!present(&retired)?,"initial route stage generation already exists");
    let mut c=crate::workspace_policy_state::open_initial_pair_for_owned_seed(w)?;
    check()?;exact_state()?;ensure!(!present(&target)?&&!present(&catalog_root)?,"initial route/catalog appeared before reserve");
    journal::reserve_initial_route(&mut c,&r)?;
    // This is the first potentially mutating qualification attempt. Failure or
    // crash leaves common pending authority, phase 0 cannot dispatch or promote.
    let qualification=qualify()?;
    ensure!(qualification.backend_scheme=="s3"&&qualification.support.remote_pack_split_enabled(),"actual S3 Pack/Split qualification refused; initial receipt retained");
    check()?;exact_state()?;ensure!(!present(&target)?&&!present(&catalog_root)?&&!present(&pending)?&&!present(&retired)?,"initial route/catalog appeared after qualification");
    // Real CREATE_NEW only. Never create or recover an expected existing catalog.
    crate::managed_local_security::create_private(&catalog_root)?;
    let catalog_parent=parent(&catalog_root)?;let catalog_parent_native=physical(&catalog_parent,true)?;let catalog_parent_acl=parent_acl(&catalog_parent)?;
    let exact_catalog_parent=||->Result<()>{
        crate::managed_local_security::locked_path_matches(&catalog_parent,&catalog_root)?;let now=parent(&catalog_root)?;
        ensure!(physical(&catalog_parent,true)?==catalog_parent_native&&physical(&now,true)?==catalog_parent_native
            &&parent_acl(&catalog_parent)?==catalog_parent_acl&&parent_acl(&now)?==catalog_parent_acl&&catalog_root.canonicalize()?==catalog_root,"initial catalog directory replaced");Ok(())
    };
    exact_catalog_parent()?;ensure!(!present(&catalog_path)?,"initial catalog unexpectedly occupied");
    let catalog=create_initial_metadata(&catalog_path,&catalog_raw)?;model::sync_dir(&catalog_root)?;model::sync_dir(&w.state)?;
    check()?;exact_state()?;exact_catalog_parent()?;ensure!(!present(&target)?&&!present(&pending)?,"initial route target/stage occupied");
    let staged=create_initial_metadata(&pending,&route_raw)?;model::sync_dir(&w.state)?;
    let prepared=journal::InitialRoutePrepared{expected:r.clone(),next:staged,catalog_parent_native:catalog_parent_native.clone(),catalog_parent_acl:catalog_parent_acl.clone(),catalog};
    check()?;exact_state()?;exact_catalog_parent()?;journal::prepare_initial_route(&mut c,&prepared)?;
    // Handle-relative no-clobber rename: there is no old file to retire.
    check()?;exact_state()?;exact_catalog_parent()?;ensure!(!present(&target)?&&!present(&retired)?,"initial route target unexpectedly occupied");
    let(file,seal,_)=capture(&pending,true)?;ensure!(seal==prepared.next,"initial route stage identity changed");
    let id=crate::managed_local_security::locked_id(&file)?;let parent_id=model::ordinary_handle_identity(&lease,true)?;
    crate::managed_local_security::rename_into_verified_directory(&file,&lease,target.file_name().context("initial route target name")?,&id,&seal.acl,&parent_id,Some(&r.parent_acl))?;
    model::sync_dir(&w.state)?;
    let (_,actual_new,raw)=capture(&target,false)?;let(_,actual_catalog,raw_catalog)=capture(&catalog_path,false)?;
    ensure!(!present(&pending)?&&!present(&retired)?&&physical(&file,false)?==actual_new.native_id&&serde_json::from_slice::<DirectS3RouteConfig>(&raw)?==*route
        &&raw_catalog.as_slice()==catalog_raw.as_slice(),"initial route/catalog final readback differs");
    check()?;exact_state()?;exact_catalog_parent()?;
    journal::settle_initial_route(&mut c,&prepared,&actual_new,(&catalog_parent_native,&catalog_parent_acl),&actual_catalog,&next)?;drop(c);
    check()?;exact_state()?;exact_catalog_parent()?;verified.verify_workspace_readonly(w,config)?;
    let(p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&owner)?;
    let p=p.context("settled initial route policy absent")?;let s=s.context("settled initial split absent")?;
    ensure!(route.matches_stored(&p.policy,Some(&s)),"settled initial route policy readback differs");
    Ok((qualification,prepared))
}

/// Actual active route checksum-only projection publication. The caller must
/// retain the already existing actual Direct workspace/remote writer owner
/// and revalidate its P6 catalog readiness throughout; no generic raw editor.
pub(crate) fn publish_owned_route_checksum(w:&model::Workspace,verified:&VerifiedProcessorFamily,
 storage_path:&Path,config:&Config,authenticated_scope:&str,before:&crate::direct_s3_processor_route::DirectS3RouteConfig,
 old:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,split:&crate::large_file_chunk_policy::LargeFileSplitPolicyV2,
 requested:crate::large_file_chunk_policy::ExternalHashCompatibility,current:impl Fn()->Result<()>)->Result<crate::direct_s3_processor_route::DirectS3RouteConfig>{
    use crate::direct_s3_processor_route::DirectS3RouteConfig;
    w.require_exclusive_owner()?;verified.verify_workspace(w,config)?;
    ensure!(model::valid_hash(authenticated_scope)&&before.enabled&&before.matches_stored(&old.policy,Some(split)),
        "actual route/current full owner projection differs");
    before.validate()?;current()?;
    let(binding_state,binding)=(w.state.clone(),crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?);
    ensure!(old.policy.binding()==&binding&&split.binding()==&binding,"actual physical workspace policy owner differs");
    let(change,next)=crate::workspace_policy_state::prepare_external_checksum_projection(old,split,requested)?;
    let mut after=before.clone();after.expected_split_revision=next.revision();after.split=next.project_for_binding(&before.binding);after.validate()?;
    ensure!(after.split.same_projected_policy(&next),"new exact projected split differs");
    // Pin actual storage config separately; it is not the file being edited.
    let storage=canonical_target(storage_path)?;
    ensure!(!storage.starts_with(&w.root),"storage config aliases workspace payload");
    let storage_folder=storage.parent().context("actual storage config parent")?;
    let storage_parent=parent(storage_folder)?;let storage_parent_id=physical(&storage_parent,true)?;let storage_parent_acl=parent_acl(&storage_parent)?;
    let(storage_held,storage_seal,storage_raw)=capture(&storage,false)?;
    ensure!(same(&parse(&storage_raw)?,config),"actual storage config changed");
    let check=||->Result<()>{
        w.require_exclusive_owner()?;w.verify()?;current()?;
        let fresh_parent=parent(storage_folder)?;
        let(_,seen,raw)=capture(&storage,false)?;
        ensure!(seen==storage_seal&&physical(&storage_held,false)?==seen.native_id&&same(&parse(&raw)?,config)
            &&physical(&fresh_parent,true)?==storage_parent_id&&physical(&storage_parent,true)?==storage_parent_id
            &&parent_acl(&fresh_parent)?==storage_parent_acl&&parent_acl(&storage_parent)?==storage_parent_acl,"actual storage config/parent changed");
        Ok(())
    };
    let target=canonical_target(&DirectS3RouteConfig::config_path(&binding_state))?;
    ensure!(target.parent()==Some(w.state.as_path())&&target!=storage,"checksum projection target is not actual route metadata");
    let folder=target.parent().context("actual route metadata parent")?;
    let lease=parent(folder)?;let parent_native=physical(&lease,true)?;let parent_acl=parent_acl(&lease)?;
    let(_,old_file,old_raw)=capture(&target,false)?;
    ensure!(serde_json::from_slice::<DirectS3RouteConfig>(&old_raw)?==*before,"actual route metadata differs");
    let next_raw=zeroize::Zeroizing::new(serde_json::to_vec_pretty(&after)?);
    ensure!(serde_json::from_slice::<DirectS3RouteConfig>(&next_raw)?==after,"new route projection differs");
    let owner_digest=b3(&serde_json::to_vec(&("CS/P6/checksum-reprojection/v1",model::ordinary_directory_full_identity(&w.root)?,
        model::ordinary_directory_full_identity(&w.state)?,authenticated_scope,before.binding.clone(),before.repo_id.as_str(),before.owner_incarnation.as_str(),before.remote_epoch.as_str()))?);
    let r=Reservation{operation:model::new_id(),owner_digest,path_digest:b3(target.as_os_str().as_encoded_bytes()),
        parent_native,parent_acl,old:old_file,new_len:next_raw.len()as u64,new_b3:b3(&next_raw)};
    let mut c=crate::workspace_policy_state::open_owned_workspace_state(w,false)?.context("actual route state authority absent")?;
    check()?;journal::reserve_with_checksum_projection(&mut c,&r,Some(change))?;
    // Generic readers now HOLD. Continue only the exact existing native
    // reservation and already-held actual Direct writer owner.
    check()?;let prepared=stage(&target,&lease,&r,&next_raw)?;journal::prepare(&mut c,&prepared)?;
    let(pending,retired)=names(&target,&r)?;
    check()?;rename_exact(&target,&retired,&r.old,&lease,&r)?;rename_exact(&pending,&target,&prepared.next,&lease,&r)?;
    let(_,new_seal,raw)=capture(&target,false)?;let(_,retired_seal,_)=capture(&retired,false)?;
    ensure!(serde_json::from_slice::<DirectS3RouteConfig>(&raw)?==after&&!present(&pending)?,"route projection physical readback differs");
    exact_parent(folder,&lease,&r)?;check()?;
    journal::settle(&mut c,&prepared,&new_seal,&retired_seal)?;drop(c);
    check()?;verified.verify_workspace_readonly(w,config)?;
    let(p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
    let p=p.context("settled route policy absent")?;let s=s.context("settled route split absent")?;
    ensure!(after.matches_stored(&p.policy,Some(&s)),"settled route projection readback differs");
    Ok(after)
}

fn fresh_route_owner_digest(w:&model::Workspace,authenticated_scope:&str,route:&crate::direct_s3_processor_route::DirectS3RouteConfig)->Result<String>{
    ensure!(model::valid_hash(authenticated_scope),"actual Direct route scope unavailable");
    Ok(b3(&serde_json::to_vec(&("CS/P6/fresh-route/v1",model::ordinary_directory_full_identity(&w.root)?,
        model::ordinary_directory_full_identity(&w.state)?,authenticated_scope,route.binding.clone(),route.repo_id.as_str(),
        route.owner_incarnation.as_str(),route.remote_epoch.as_str()))?))
}
/// Noncreating read of whether this workspace carries a settled Fresh16
/// route/catalog enrollment marker in its authoritative workspace state DB.
pub(crate) fn has_registered_route_enrollment(w:&model::Workspace)->Result<bool>{
    crate::workspace_policy_state::with_owned_state_scope(w,|dir,scope|{
        let(_,enrolled)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            journal::require_settled(tx)?;
            journal::has_fresh_route_enrollment(tx)
        })?;
        Ok(enrolled)
    })
}
/// Noncreating check for registered ordinary startup when the route name
/// vanished. The marker is in the same authoritative workspace state DB.
pub(crate) fn require_no_missing_route_enrollment(w:&model::Workspace)->Result<()>{
    ensure!(!has_registered_route_enrollment(w)?,"registered Direct route metadata missing (its identity is no longer stored); enrollment retained");
    Ok(())
}
/// Existing route attachment never creates a directory. The immutable route
/// subject is independent of current transform generation and checksum choice.
pub(crate) fn require_registered_route_catalog(w:&model::Workspace,route:&crate::direct_s3_processor_route::DirectS3RouteConfig,
    authenticated_scope:&str)->Result<()>{
    let owner=fresh_route_owner_digest(w,authenticated_scope,route)?;
    let folder=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
    let lease=parent(&folder)?;
    let id=physical(&lease,true)?;let security=parent_acl(&lease)?;
    crate::workspace_policy_state::with_owned_state_scope(w,|dir,scope|{
        let(_,())=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            journal::require_ready_fresh_catalog(tx,&owner,&id,&security)
        })?;
        Ok(())
    })?;
    crate::managed_local_security::locked_path_matches(&lease,&folder)?;
    let meta=fs::symlink_metadata(folder.join("committed-catalog.json")).context("registered Direct catalog file missing; retained")?;
    ensure!(meta.is_file()&&!meta.file_type().is_symlink()&&meta.file_attributes()&0x400==0,"registered Direct catalog file is not ordinary");
    ensure!(physical(&lease,true)?==id&&parent_acl(&lease)?==security,"registered Direct catalog root changed");
    w.verify()
}
/// First publication: no old leaf or fake old FileSeal. Caller has the
/// actual retained owner/remote writer and supplies a repeatable, positive
/// empty-index/remote-root/selection observation (never merely an absent file).
pub(crate) fn publish_owned_fresh_route(w:&model::Workspace,verified:&VerifiedProcessorFamily,
    storage_path:&Path,config:&Config,authenticated_scope:&str,
    after:&crate::direct_s3_processor_route::DirectS3RouteConfig,
    old:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,old_split:&crate::large_file_chunk_policy::LargeFileSplitPolicyV2,
    next:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,next_split:&crate::large_file_chunk_policy::LargeFileSplitPolicyV2,
    current:impl Fn()->Result<String>)->Result<()>{
    use crate::direct_s3_processor_route::{DirectS3RouteConfig,DIRECT_S3_ROUTE_STATE_DIR};
    use journal::{FreshRouteReservation,FreshRoutePrepared};
    w.require_exclusive_owner()?;verified.verify_workspace(w,config)?;
    ensure!(verified.was_fresh_enrollment()&&model::valid_hash(authenticated_scope)&&after.enabled,
        "fresh route requires actual new registered owner evidence");
    after.validate()?;
    let binding=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
    ensure!(old.policy.binding()==&binding&&old_split.binding()==&binding&&next.policy.binding()==&binding
        &&next_split.binding()==&binding&&after.policy.same_projected_policy(&next.policy)&&after.split.same_projected_policy(next_split),
        "fresh route is not actual owner policy projection");
    let absence=current()?;ensure!(model::valid_hash(&absence),"fresh route absence proof unavailable");
    let storage=canonical_target(storage_path)?;
    ensure!(!storage.starts_with(&w.root),"storage config aliases workspace payload");
    let storage_folder=storage.parent().context("actual storage config parent")?;
    let storage_parent=parent(storage_folder)?;let storage_parent_id=physical(&storage_parent,true)?;let storage_parent_acl=parent_acl(&storage_parent)?;
    let(storage_held,storage_seal,storage_raw)=capture(&storage,false)?;
    ensure!(same(&parse(&storage_raw)?,config),"actual storage config changed");
    let target=DirectS3RouteConfig::config_path(&w.state);
    let folder=target.parent().context("fresh route parent unavailable")?;
    ensure!(folder==w.state&&target!=storage&&!present(&target)?&&!present(&w.state.join(DIRECT_S3_ROUTE_STATE_DIR))?,"prior route evidence retained");
    let lease=parent(folder)?;let parent_native=physical(&lease,true)?;let parent_acl_digest=parent_acl(&lease)?;
    let raw=zeroize::Zeroizing::new(serde_json::to_vec_pretty(after)?);
    ensure!(serde_json::from_slice::<DirectS3RouteConfig>(&raw)?==*after,"fresh route projection readback differs");
    let owner_digest=fresh_route_owner_digest(w,authenticated_scope,after)?;
    let r=FreshRouteReservation{operation:model::new_id(),owner_digest,path_digest:b3(target.as_os_str().as_encoded_bytes()),
        parent_native,parent_acl:parent_acl_digest,absence_digest:absence,new_len:raw.len()as u64,new_b3:b3(&raw),
        old_bundle:crate::workspace_policy_state::fresh_route_bundle_digest(old,old_split)?,
        new_bundle:crate::workspace_policy_state::fresh_route_bundle_digest(next,next_split)?,old_generation:old.control_generation};
    let check=||->Result<()>{
        w.require_exclusive_owner()?;w.verify()?;
        ensure!(current()?==r.absence_digest,"fresh route prior layout evidence changed");
        let fresh_parent=parent(storage_folder)?;
        let(_,seen,bytes)=capture(&storage,false)?;
        ensure!(seen==storage_seal&&physical(&storage_held,false)?==seen.native_id&&same(&parse(&bytes)?,config)
            &&physical(&fresh_parent,true)?==storage_parent_id&&physical(&storage_parent,true)?==storage_parent_id
            &&parent_acl(&fresh_parent)?==storage_parent_acl&&parent_acl(&storage_parent)?==storage_parent_acl,"actual storage config changed");
        crate::managed_local_security::locked_path_matches(&lease,folder)?;
        let now=parent(folder)?;
        ensure!(physical(&lease,true)?==r.parent_native&&physical(&now,true)?==r.parent_native
            &&parent_acl(&lease)?==r.parent_acl&&parent_acl(&now)?==r.parent_acl,"fresh route parent changed");
        Ok(())
    };
    let pending=folder.join(format!(".cs-config-edit-{}.pending",r.operation));
    let mut c=crate::workspace_policy_state::open_owned_workspace_state(w,false)?.context("actual fresh route state absent")?;
    let catalog=w.state.join(DIRECT_S3_ROUTE_STATE_DIR);
    check()?;ensure!(!present(&target)?&&!present(&pending)?&&!present(&catalog)?,"fresh route names occupied");
    journal::reserve_fresh_route(&mut c,&r)?;
    check()?;ensure!(!present(&target)?&&!present(&catalog)?,"fresh route target or catalog occupied");
    let mut file=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).create_new(true).open(&pending)?;
    ensure!(file.metadata()?.len()==0&&file.metadata()?.file_attributes()&(0x400|0x40|0x1000|0x40000|0x100000|0x400000)==0,
        "fresh route stage is not ordinary new metadata");
    let id=physical(&file,false)?;let initial_acl=acl(&file)?;
    crate::managed_local_security::locked_path_matches(&file,&pending)?;
    file.write_all(&raw)?;file.flush()?;file.sync_all()?;
    let(_,seen,bytes)=capture(&pending,false)?;
    ensure!(seen.native_id==id&&seen.acl==initial_acl&&bytes.as_slice()==raw.as_slice(),"fresh route stage changed");
    check()?;model::sync_dir(folder)?;
    let prepared=FreshRoutePrepared{expected:r.clone(),next:seen};
    journal::prepare_fresh_route(&mut c,&prepared)?;
    drop(file);
    check()?;ensure!(!present(&target)?,"fresh route destination occupied");
    let(file,actual,_)=capture(&pending,true)?;
    ensure!(actual==prepared.next,"fresh route exact stage changed");
    let f_id=crate::managed_local_security::locked_id(&file)?;
    let p_id=model::ordinary_handle_identity(&lease,true)?;
    crate::managed_local_security::rename_into_verified_directory(&file,&lease,target.file_name().context("fresh target missing")?,
        &f_id,&actual.acl,&p_id,Some(&r.parent_acl))?;
    ensure!(!present(&pending)?&&physical(&file,false)?==actual.native_id,"fresh route publication not confirmed");
    let(_,actual_new,bytes)=capture(&target,false)?;
    ensure!(actual_new==actual&&serde_json::from_slice::<DirectS3RouteConfig>(&bytes)?==*after,"fresh route publication readback differs");
    check()?;ensure!(!present(&catalog)?,"fresh route catalog occupied");model::sync_dir(folder)?;
    journal::settle_fresh_route(&mut c,&prepared,&actual_new,next,next_split)?;
    // The second stage is only fresh metadata directory enrollment; never
    // create_dir_all on a possibly lost existing catalog. Same actual owner
    // and remote writer, same held config and parent, exact persisted arm.
    check()?;verified.verify_workspace_readonly(w,config)?;
    ensure!(!present(&catalog)?,"fresh catalog destination occupied");
    journal::arm_fresh_catalog(&mut c,&prepared)?;
    check()?;ensure!(!present(&catalog)?&&capture(&target,false)?.1==prepared.next,"fresh route/catalog evidence changed");
    fs::create_dir(&catalog)?;
    let catalog_lease=parent(&catalog)?;
    let catalog_native=physical(&catalog_lease,true)?;let catalog_security=parent_acl(&catalog_lease)?;
    ensure!(fs::read_dir(&catalog)?.next().is_none(),"fresh catalog root not empty");
    crate::managed_local_security::locked_path_matches(&catalog_lease,&catalog)?;
    let initial=crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes(after)?;
    let leaf=catalog.join("committed-catalog.json");
    let mut catalog_file=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).create_new(true).open(&leaf)?;
    let initial_id=physical(&catalog_file,false)?;let initial_acl=acl(&catalog_file)?;
    crate::managed_local_security::locked_path_matches(&catalog_file,&leaf)?;
    catalog_file.write_all(&initial)?;catalog_file.flush()?;catalog_file.sync_all()?;
    let(_,initial_seal,bytes)=capture(&leaf,false)?;
    ensure!(initial_seal.native_id==initial_id&&initial_seal.acl==initial_acl&&bytes.as_slice()==initial.as_slice(),"initial catalog readback differs");
    model::sync_dir(&catalog)?;model::sync_dir(folder)?;
    check()?;
    ensure!(capture(&target,false)?.1==prepared.next&&physical(&catalog_lease,true)?==catalog_native
        &&parent_acl(&catalog_lease)?==catalog_security&&capture(&leaf,false)?.1==initial_seal,"fresh catalog identity changed before receipt");
    let children=fs::read_dir(&catalog)?.collect::<std::io::Result<Vec<_>>>()?;
    ensure!(children.len()==1&&children[0].file_name()==std::ffi::OsStr::new("committed-catalog.json"),"foreign catalog enrollment evidence");
    journal::settle_fresh_catalog(&mut c,&prepared,&catalog_native,&catalog_security,&initial_seal)?;
    drop(c);check()?;verified.verify_workspace_readonly(w,config)?;
    let(p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
    let p=p.context("fresh route settled policy absent")?;let s=s.context("fresh route settled split absent")?;
    ensure!(after.policy.same_projected_policy(&p.policy)&&after.split.same_projected_policy(&s),"fresh route committed projection differs");
    require_registered_route_catalog(w,after,authenticated_scope)?;
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn initial_metadata_create_new_real_native_seal_no_overwrite()->Result<()>{
        let t=tempfile::tempdir()?;let parent_path=t.path().canonicalize()?.join("private");
        crate::managed_local_security::create_private(&parent_path)?;
        let path=parent_path.join("catalog.json");let bytes=b"owned metadata only";
        let seal=create_initial_metadata(&path,bytes)?;let(_,actual,raw)=capture(&path,false)?;
        assert_eq!(actual,seal);assert_eq!(raw.as_slice(),bytes);
        assert!(create_initial_metadata(&path,b"unexpected replacement").is_err());
        let(_,after,raw)=capture(&path,false)?;assert_eq!(after,seal);assert_eq!(raw.as_slice(),bytes);
        // A same-byte foreign inode never equals the original native proof.
        let foreign=parent_path.join("foreign.json");let different=create_initial_metadata(&foreign,bytes)?;
        assert_eq!(different.b3,seal.b3);assert_ne!(different.native_id,seal.native_id);
        assert!(create_initial_metadata(&parent_path.join("empty.json"),b"").is_err());
        assert!(!present(&parent_path.join("empty.json"))?);Ok(())
    }
    use crate::{processor_family::ProcessorFamily,processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
    #[test]
    fn actual_pending_external_config_fences_family_and_generic_policy_readers()->Result<()>{
        let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
        let root=temp.join("root");let remote=temp.join("remote");let config_dir=temp.join("config");
        for p in [&root,&remote,&config_dir]{fs::create_dir(p)?;}
        let state=temp.join("state");let registry=Registry::owned_fixture(&t)?;
        let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
         "cloudsync_checksum_compatibility_seed":"off","options":{"root":remote.to_string_lossy(),"check_seconds":"1"}}))?;
        let route=RegisteredWorkspaceRoute::preflight_in(registry,"pending-config-fence",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
        let(w,verified)=route.open(&cfg)?;let path=config_dir.join("storage.json");
        let raw=serde_json::to_vec(&cfg)?;fs::write(&path,&raw)?;
        let(_,old,_)=capture(&path,false)?;
        let parent=parent(&config_dir)?;let parent_native=physical(&parent,true)?;let parent_acl=parent_acl(&parent)?;
        let mut after=cfg.clone();after.options.insert("check_seconds".into(),"10".into());let next=serde_json::to_vec(&after)?;
        let r=Reservation{operation:model::new_id(),owner_digest:b3(b"owned fixture"),path_digest:b3(path.as_os_str().as_encoded_bytes()),
            parent_native,parent_acl,old,new_len:next.len()as u64,new_b3:b3(&next)};
        let binding=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
        assert!(crate::workspace_policy_state::load_pair(&w.state)?.0.is_some());
        let mut c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("actual state unavailable")?;
        journal::reserve(&mut c,&r)?;drop(c);
        assert!(verified.verify_workspace_readonly(&w,&cfg).is_err());
        assert!(verified.verify_workspace(&w,&cfg).is_err());
        assert!(crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding).is_err());
        assert!(crate::workspace_policy_state::load_pair(&w.state).is_err());
        assert_eq!(fs::read(&path)?,raw);
        let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("actual state unavailable")?;
        assert!(journal::require_settled(&c).is_err());Ok(())
    }
    #[test]
    fn actual_checksum_projection_receipt_and_policy_cas_settle_together()->Result<()>{
        use crate::large_file_chunk_policy::ExternalHashCompatibility;
        let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
        let root=temp.join("root");let remote=temp.join("remote");
        for p in [&root,&remote]{fs::create_dir(p)?;}
        let state=temp.join("state");let registry=Registry::owned_fixture(&t)?;
        let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
           "cloudsync_checksum_compatibility_seed":"off","options":{"root":remote.to_string_lossy()}}))?;
        let route=RegisteredWorkspaceRoute::preflight_in(registry,"checksum-receipt",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
        let(w,verified)=route.open(&cfg)?;
        let binding=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
        let(policy,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
        let policy=policy.context("fixture policy absent")?;let split=split.context("fixture split absent")?;
        let(change,next)=crate::workspace_policy_state::prepare_external_checksum_projection(&policy,&split,ExternalHashCompatibility::RcloneSha1OpenListSha256)?;
        // Actual small metadata file publication, not synthetic provider
        // payload or a claim of remote route qualification.
        let target=w.state.join("fixture-route-projection.json");let old_raw=serde_json::to_vec(&split)?;fs::write(&target,&old_raw)?;
        let (_,old,_)=capture(&target,false)?;let next_raw=serde_json::to_vec(&next)?;
        let folder=target.parent().context("fixture route parent")?;let lease=parent(folder)?;
        let mut c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("actual state unavailable")?;
        let r=Reservation{operation:model::new_id(),owner_digest:b3(b"owned fixture checksum projection"),path_digest:b3(target.as_os_str().as_encoded_bytes()),
            parent_native:physical(&lease,true)?,parent_acl:parent_acl(&lease)?,old,new_len:next_raw.len()as u64,new_b3:b3(&next_raw)};
        journal::reserve_with_checksum_projection(&mut c,&r,Some(change.clone()))?;
        assert!(verified.verify_workspace_readonly(&w,&cfg).is_err());
        assert!(crate::workspace_policy_state::load_pair(&w.state).is_err());
        let prepared=stage(&target,&lease,&r,&next_raw)?;journal::prepare(&mut c,&prepared)?;
        let (pending,retired)=names(&target,&r)?;
        rename_exact(&target,&retired,&r.old,&lease,&r)?;rename_exact(&pending,&target,&prepared.next,&lease,&r)?;
        let (_,new_seal,new_raw)=capture(&target,false)?;let (_,retired_seal,retired_raw)=capture(&retired,false)?;
        assert_eq!(*new_raw,next_raw);assert_eq!(*retired_raw,old_raw);
        assert!(journal::settle(&mut c,&prepared,&retired_seal,&new_seal).is_err());
        assert!(journal::require_settled(&c).is_err());
        journal::settle(&mut c,&prepared,&new_seal,&retired_seal)?;
        journal::require_settled(&c)?;drop(c);verified.verify_workspace_readonly(&w,&cfg)?;
        let(p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
        let p=p.context("settled policy absent")?;let s=s.context("settled split absent")?;
        assert_eq!(p.policy,policy.policy);assert_eq!(p.policy_digest,policy.policy_digest);assert_eq!(p.control_generation,2);assert_eq!(s,next);
        assert_eq!(s.checksum_compatibility(),ExternalHashCompatibility::RcloneSha1OpenListSha256);
        let mut c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("actual state absent")?;
        let mut second=r;second.operation=model::new_id();
        assert!(journal::reserve_with_checksum_projection(&mut c,&second,Some(change)).is_err());
        assert_eq!(fs::read(&target)?,next_raw);assert_eq!(fs::read(&retired)?,old_raw);
        Ok(())
    }
    #[test]
    fn actual_owned_config_repair_retains_exact_old_inode_and_settles_receipt()->Result<()>{
        let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
        let root=temp.join("root");let remote=temp.join("remote");let config_dir=temp.join("config");
        for p in [&root,&remote,&config_dir]{fs::create_dir(p)?;}
        let state=temp.join("state");let registry=Registry::owned_fixture(&t)?;
        let cfg_json=serde_json::json!({"backend":"local","processor_family":"cloudsync",
            "options":{"root":remote.to_string_lossy(),"check_seconds":"1"}});
        let mut cfg:Config=serde_json::from_value(cfg_json)?;
        let route=RegisteredWorkspaceRoute::preflight_in(registry,"metadata-repair",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
        let (w,verified)=route.open(&cfg)?;
        let config_path=config_dir.join("storage.json");
        let raw=serde_json::to_vec_pretty(&cfg)?;fs::write(&config_path,&raw)?;
        let (_,old,_) = capture(&config_path,false)?;
        // A genuine local fixture destination supplies an independently
        // observed native scope, never credentials or remote network.
        let scope=b3(&serde_json::to_vec(&("owned-local-fixture",model::ordinary_directory_full_identity(&remote)?))?);
        let repairs=auto_repair_storage_config_owned(&config_path,&w,&verified,&mut cfg,&scope)?;
        ensure!(repairs.iter().any(|r|r.field=="check_seconds"),"expected interval repair");
        assert_eq!(cfg.options["check_seconds"],"10");
        assert!(same(&Config::read(&config_path)?,&cfg));
        let retired=fs::read_dir(&config_dir)?.filter_map(|entry|entry.ok()).filter(|entry|entry.file_name().to_string_lossy().ends_with(".retired")).collect::<Vec<_>>();
        assert_eq!(retired.len(),1);assert_eq!(capture(&retired[0].path(),false)?.1,old);
        assert_eq!(fs::read(retired[0].path())?,raw);
        assert_eq!(fs::read_dir(&config_dir)?.count(),2);
        let (_,current,_) = capture(&config_path,false)?;
        assert_ne!(current.native_id,old.native_id);
        let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("actual state unavailable")?;
        journal::require_settled(&c)?;
        let n:i64=c.query_row("SELECT COUNT(*) FROM external_config_edit_receipt",[],|r|r.get(0))?;
        assert_eq!(n,1);
        let mut stale=cfg.clone();stale.options.insert("check_seconds".into(),"2".into());
        assert!(auto_repair_storage_config_owned(&config_path,&w,&verified,&mut stale,&scope).is_err());
        assert!(same(&Config::read(&config_path)?,&cfg));assert_eq!(fs::read_dir(&config_dir)?.count(),2);
        Ok(())
    }

    #[test]
    fn actual_fresh_route_native_metadata_preserves_seed_and_holds_foreign_target()->Result<()>{
        use crate::large_file_chunk_policy::{ExternalHashCompatibility,LargeFileSplitPolicyV2,SplitSettingV2,SplitFormatV2};
        use crate::direct_s3_processor_route::{DirectS3RouteEnableRequest,DirectS3RouteConfig,RouteLimitsConfig};
        use crate::processor_policy::{Policy,Effective};
        for (seed,collision) in [(ExternalHashCompatibility::Off,0),
            (ExternalHashCompatibility::RcloneSha1OpenListSha256,0),(ExternalHashCompatibility::Off,1),
            (ExternalHashCompatibility::Off,2)]{
            let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
            let root=temp.join("root");let remote=temp.join("remote");let config_dir=temp.join("config");
            for p in [&root,&remote,&config_dir]{fs::create_dir(p)?;}
            let state=temp.join("state");let registry=Registry::owned_fixture(&t)?;
            let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
                "cloudsync_checksum_compatibility_seed":seed,"options":{"root":remote.to_string_lossy()}}))?;
            let storage=config_dir.join("storage.json");fs::write(&storage,serde_json::to_vec(&cfg)?)?;
            let route=RegisteredWorkspaceRoute::preflight_in(registry,"fresh-route-projection",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
            let(w,verified)=route.open(&cfg)?;
            assert!(verified.was_fresh_enrollment());
            let binding=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
            let (old,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
            let old=old.context("fresh fixture policy absent")?;let split=split.context("fresh fixture split absent")?;
            assert_eq!(split.checksum_compatibility(),seed);
            // Metadata-publisher fixture only: real isolated local owner and
            // native file, no claimed S3 transport or remote catalog authority.
            let selection=crate::allow_roots::Binding::new("direct","fixture-epoch","fixture-root")
                .map_err(|e|anyhow::anyhow!("fixture selection binding: {e:?}"))?;
            let requested=Policy::new(selection.clone(),Effective{pack:true,..Default::default()},vec![])?;
            let requested_split=LargeFileSplitPolicyV2::new(selection.clone(),0,SplitSettingV2::Configured{
                format:SplitFormatV2::OpenListFolder,threshold_bytes:16*1024*1024,part_bytes:4*1024*1024},vec![])?;
            let(next,next_split)=crate::workspace_policy_state::draft_fresh_route_projection(&old,&split,&requested,&requested_split,true)?;
            assert_eq!(next_split.checksum_compatibility(),seed);
            let request=DirectS3RouteEnableRequest{expected_selection_revision:0,policy:next.policy.project_for_binding(&selection),
                split:next_split.project_for_binding(&selection),pack_target_bytes:8*1024*1024,limits:RouteLimitsConfig::standard_large(),
                key_params:None,master_key_env:None,master_key_override:None,repo_id:None,owner_incarnation:None,remote_epoch:None};
            let after=request.build_config(&selection,"local-owned-fixture")?;
            let target=DirectS3RouteConfig::config_path(&w.state);
            let native=model::ordinary_directory_full_identity(&remote)?;
            let scoped=b3(&serde_json::to_vec(&("fresh-route-metadata-fixture",native.clone()))?);
            let calls=std::cell::Cell::new(0u32);
            let check=||->Result<String>{
                ensure!(model::ordinary_directory_full_identity(&remote)?==native&&fs::read_dir(&remote)?.next().is_none()
                    &&!present(&w.state.join("direct.db"))?,"fixture prior layout evidence");
                calls.set(calls.get()+1);
                if collision==1&&calls.get()==3{fs::write(&target,b"foreign exact leaf retained")?;}
                if collision==2&&calls.get()==8{
                    let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                    fs::create_dir(&catalog)?;
                    fs::write(catalog.join("foreign.txt"),b"foreign directory retained")?;
                }
                Ok(scoped.clone())
            };
            let result=publish_owned_fresh_route(&w,&verified,&storage,&cfg,&scoped,&after,&old,&split,&next,&next_split,check);
            if collision!=0{
                assert!(result.is_err());
                let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("fixture state unavailable")?;
                assert!(journal::require_settled(&c).is_err());
                let (p,s):(Vec<u8>,Vec<u8>)=c.query_row("SELECT policy,split FROM processor_policy_bundle WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
                if collision==1{
                    assert_eq!(fs::read(&target)?,b"foreign exact leaf retained");
                    assert_eq!(p,serde_json::to_vec(&old)?);assert_eq!(s,serde_json::to_vec(&split)?);
                }else{
                    let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                    assert_eq!(fs::read(catalog.join("foreign.txt"))?,b"foreign directory retained");
                    assert!(!present(&catalog.join("committed-catalog.json"))?);
                    assert_eq!(p,serde_json::to_vec(&next)?);assert_eq!(s,serde_json::to_vec(&next_split)?);
                    assert!(journal::has_fresh_route_enrollment(&c)?);
                }
                assert!(crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding).is_err());
            }else{
                result?;
                assert_eq!(serde_json::from_slice::<DirectS3RouteConfig>(&fs::read(&target)?)?,after);
                let (p,s)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&binding)?;
                let p=p.context("fresh committed policy absent")?;let s=s.context("fresh committed split absent")?;
                assert_eq!(p.control_generation,old.control_generation+1);
                assert!(p.policy.default_effective().pack&&s.default_setting()==requested_split.default_setting());
                assert_eq!(s.checksum_compatibility(),seed);
                assert!(after.policy.same_projected_policy(&p.policy)&&after.split.same_projected_policy(&s));
                let c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.context("fixture state unavailable")?;
                journal::require_settled(&c)?;
                assert_eq!(c.query_row("SELECT COUNT(*) FROM external_config_edit_receipt",[],|r|r.get::<_,i64>(0))?,1);
                let catalog=w.state.join(crate::direct_s3_processor_route::DIRECT_S3_ROUTE_STATE_DIR);
                assert!(catalog.is_dir());
                let initial=catalog.join("committed-catalog.json");
                assert_eq!(fs::read(&initial)?,crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes(&after)?);
                require_registered_route_catalog(&w,&after,&scoped)?;
                assert!(require_no_missing_route_enrollment(&w).is_err());
                drop(c);
                // Remove only owned synthetic metadata by exact rename. The
                // same physical root with a lost catalog can never look empty.
                let saved_leaf=temp.join("saved-catalog.json");
                fs::rename(&initial,&saved_leaf)?;
                assert!(require_registered_route_catalog(&w,&after,&scoped).is_err());
                use crate::direct_s3_processor_route::{P6SessionCatalogAdapter,DirectS3DurableCatalogAdapter};
                if let Ok(adapter)=P6SessionCatalogAdapter::reopen_registered_catalog_root(
                    crate::remote_store::Store::Local(remote.clone()),after.clone(),&w.state,None,false){
                    assert!(adapter.list_committed().is_err());
                }
                assert!(!present(&initial)?);
                fs::rename(&saved_leaf,&initial)?;
                require_registered_route_catalog(&w,&after,&scoped)?;
                // A foreign same-bytes directory cannot adopt the receipt.
                let saved_root=temp.join("saved-catalog-root");
                fs::rename(&catalog,&saved_root)?;
                fs::create_dir(&catalog)?;
                fs::write(catalog.join("committed-catalog.json"),fs::read(saved_root.join("committed-catalog.json"))?)?;
                assert!(require_registered_route_catalog(&w,&after,&scoped).is_err());
                fs::rename(&catalog,temp.join("foreign-catalog-root"))?;
                fs::rename(&target,temp.join("saved-route.json"))?;
                assert!(require_no_missing_route_enrollment(&w).is_err());
            }
        }
        Ok(())
    }
}
