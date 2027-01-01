use crate::model::{Entry,Manifest,valid_path};
use crate::wps::{WpsClient,WpsIdentity};
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,sync::Arc, time::{Duration,UNIX_EPOCH}};
use reqwest::Client;
use cloudsync_transfer_io::http::RequestIo;
#[path="cloud_directory_feedback.rs"]
mod directory_feedback;
pub(crate) use directory_feedback::DirectoryActivity;
use directory_feedback::DirectoryFeedback;
#[path="cloud_issue_tree.rs"]
mod issue_tree;
pub(crate) use issue_tree::IssueTree;
#[path="cloud_scope_feedback.rs"]
mod scope_feedback;
#[path="cloud_cache_progress.rs"]
mod cache_progress;
#[path="cloud_hydration.rs"]
mod hydration;
#[path="cloud_selection_scope.rs"]
mod selection_scope;
#[path="cloud_joint_publisher.rs"]
mod joint_publisher;
pub use joint_publisher::*;
#[path="machine_registration_witness.rs"]
mod machine_witness;
use machine_witness::MachineWitness;
#[path="cloud_async_io.rs"]
mod async_io;
type ReadRange=extern "C" fn(*mut c_void,*const u8,u32,i64,*mut u8,u32,*const c_void)->i32;
extern "C"{
    fn cs_expose_placeholders()->i32;
    fn cs_cloud_volume(root:*const u16)->i32;
    fn cs_hide_local_directory(p:*const u16)->i32;
    fn cs_desktop_root(out:*mut u16,cap:u32)->i32;
    fn cs_check_agent_idle()->i32;
    fn cs_check_workspace_retire_idle()->i32;
    fn cs_file_id(p:*const u16,volume:*mut u64,id:*mut u64)->i32;
    fn cs_is_cloud(p:*const u16)->i32;
    fn cs_query(p:*const u16,b:*mut u8,cap:u32,len:*mut u32,state:*mut i32,size:*mut u64,on_disk:*mut u64,pinned:*mut i32)->i32;
    fn cs_local_data_available(p:*const u16)->i32;
        fn cs_cache_policy(p:*const u16,id:*const u8,len:u32,exclude:i32)->i32;
    fn cs_mark_local_outside(root:*const u16,p:*const u16,volume:u64,file:u64)->i32;
    fn cs_is_local_excluded_handle(raw_handle:*mut c_void)->i32;
    fn cs_mark_work_item_excluded(root:*const u16,p:*const u16)->i32;
    fn cs_exclusion_pin(p:*const u16,id:*const u8,len:u32,exclude:i32)->i32;
    fn cs_provider_status(p:*mut c_void,status:i32)->i32;
    fn cs_provider_search_maintenance(p:*mut c_void,advice:*mut i32)->i32;
    fn cs_provider_explorer_health(p:*mut c_void,force:i32,outcome:*mut i32,detail_hr:*mut i32)->i32;
    fn cs_notify_sync_result(p:*const u16)->i32;
    fn cs_shell_transfer_progress(p:*const u16,completed:u64,total:u64,active:i32)->i32;
    fn cs_report_hydration_progress(request:*const c_void,completed:u64,total_hint:u64);
    fn cs_shell_sync_status(p:*const u16,state:i32)->i32;
    fn cs_shell_processor_badges(p:*const u16,mask:u32)->i32;
    fn cs_shell_outside_badge(p:*const u16)->i32;
    fn cs_shell_read_sync_flags(p:*const u16,value:*mut u32)->i32;
    fn cs_shell_probe_pending(p:*const u16,mask_out:*mut u32)->i32;
    fn cs_probe_cf_pending(p:*const u16,is_sync_root:i32,mask_out:*mut u32)->i32;
    fn cs_shell_read_transfer_progress(p:*const u16,completed:*mut u64,total:*mut u64,active:*mut i32)->i32;
    fn cs_shell_registered(p:*const u16)->i32;
    fn cs_shell_verify_and_repair_sync_root(root:*const u16,scope_capability:i32,allow_elevated_repair:i32,repaired:*mut i32)->i32;
    fn cs_shell_force_repair_sync_root(root:*const u16,scope_capability:i32,allow_elevated_repair:i32,repaired:*mut i32)->i32;
    fn cs_shell_repair_sync_root_acl(root:*const u16,sid:*const u16)->i32;
    fn cs_shell_notification_stats(item_updates:*mut u64,dir_refreshes:*mut u64,reset:i32)->i32;
    fn cs_shell_query_sync_root(root:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_shell_explorer_schema_status(root:*const u16,status:*mut u32)->i32;
    fn cs_shell_read_item_properties(p:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_shell_read_joint_custom_states(root:*const u16,path:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_shell_joint_generation(root:*const u16,generation:*mut u8)->i32;
    fn cs_shell_observe_joint_v3_registration(root:*const u16,generation:*mut u8,volume:*mut u64,file:*mut u64)->i32;
    fn cs_shell_publish_joint_vector(root:*const u16,path:*const u16,generation:*const u8,root_volume:u64,root_file:u64,
        volume:u64,file:u64,is_directory:i32,prop_ids:*const u8,icon_ids:*const u16,count:u32)->i32;
    fn cs_machine_witness_context(base:*mut u16,base_cap:u32,sid:*mut u16,sid_cap:u32)->i32;
    fn cs_machine_removal_census_context(expected_generation:*const u16,base:*mut u16,base_cap:u32)->i32;
    fn cs_machine_owner_dir_qualified(path:*const u16,sid:*const u16)->i32;
    fn cs_machine_shell_registration_count(count:*mut u32)->i32;
    fn cs_machine_uninstall_idle()->i32;
    fn cs_sync_root_definitely_absent(p:*const u16)->i32;
    fn cs_fresh_root_query(held:*mut c_void,query:*mut i32)->i32;
    fn cs_shell_selection_scope_qualified(root:*const u16)->i32;
    fn cs_shell_publish_selection_scope(root:*const u16,path:*const u16,root_volume:u64,root_file:u64,volume:u64,file:u64,
        identity:*const u8,len:u32,exclude:i32,current:extern "C" fn(*mut c_void)->i32,context:*mut c_void)->i32;
    fn cs_reidentify(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:u64)->i32;
    fn cs_connect(p:*const u16,read:ReadRange,submit:async_io::Submit,progress:Option<cache_progress::Callback>,user:*mut c_void,reject_initial:i32,wps_scope_capability:i32,checkpoint:extern "C" fn(u32),out:*mut *mut c_void)->i32;
    fn cs_set_pause_hydration_reject(p:*mut c_void,reject:i32)->i32;
    fn cs_begin_disconnect(p:*mut c_void)->i32;
    fn cs_disconnect(p:*mut c_void,terminal:i32)->i32;
    fn cs_unregister(p:*const u16)->i32;
    fn cs_root_owned(p:*const u16)->i32;
    fn cs_check_local_revert(p:*const u16)->i32;
    fn cs_revert(p:*const u16,allow_hydration:i32)->i32;
    fn cs_revert_conflict(path:*const u16,volume:u64,file:u64,root_file:u64,identity:*const u8,len:u32,size:u64)->i32;
    fn cs_revert_unpinned_conflict_exact(path:*const u16,volume:u64,file:u64,root_file:u64,identity:*const u8,len:u32,size:u64)->i32;
    fn cs_revert_pinned_conflict_held(path:*const u16,handle:*mut c_void,volume:u64,file:u64,root_file:u64,identity:*const u8,len:u32,size:u64)->i32;
    fn cs_pin_conflict_exact(path:*const u16,volume:u64,file:u64,root_file:u64,identity:*const u8,len:u32,size:u64)->i32;
    fn cs_create(dir:*const u16,name:*const u16,size:i64,id:*const u8,len:u32)->i32;
    fn cs_create_version(dir:*const u16,name:*const u16,size:i64,modified:u64,id:*const u8,len:u32)->i32;
    fn cs_replace(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:i64,remove:i32)->i32;
    fn cs_begin_directory_read(path:*const u16,stamp:*mut i64)->*mut c_void;
    fn cs_end_directory_read(handle:*mut c_void,stamp:i64);
    fn cs_mark_synced_directory(p:*const u16,volume:u64,file_id:u64,verified:*mut i32)->i32;
    fn cs_mark(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
    fn cs_mark_resident(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
    fn cs_repin_resident(p:*const u16,expected:*const u8,len:u32)->i32;
    fn cs_migrate_resident_v1(p:*const u16,old_v1:*const u8,old_len:u32,new_v2:*const u8,new_len:u32)->i32;
    fn cs_set_pin_state_exact(p:*const u16,expected:*const u8,len:u32,pin:i32)->i32;
    fn cs_revert_resident_exact(p:*const u16,volume:u64,file_id:u64,size:u64,modified:u64)->i32;
    fn cs_mark_conflict_fresh_exact(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
}
#[derive(Serialize,Deserialize)]
struct Identity{provider:String,path:String,entry:Entry}
fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
fn hr(v:i32)->Result<i32>{ensure!(v>=0,"Cloud Filter HRESULT 0x{:08X}",v as u32);Ok(v)}
pub fn expose_placeholders()->Result<()>{hr(unsafe{cs_expose_placeholders()})?;Ok(())}
pub(crate) fn hide_local_directory(p:&Path)->Result<()>{
    hr(unsafe{cs_hide_local_directory(wide(p).as_ptr())})?;Ok(())
}
use crate::sync_protocol::connection_checkpoint;
extern "C" fn native_checkpoint(step:u32) {
    let _=std::panic::catch_unwind(||match step {
        1=>connection_checkpoint("root"),
        2=>connection_checkpoint("shell"),
        3=>connection_checkpoint("filter"),
        _=>(),
    });
}
fn validate_cloud_volume(root:&Path)->Result<()>{
    connection_checkpoint("volume");
    ensure!(hr(unsafe{cs_cloud_volume(wide(root).as_ptr())})?==0,"Files On-Demand requires an NTFS volume; choose an NTFS folder or disable Files On-Demand");
    Ok(())
}
fn path_has_appdata_component(p:&Path)->bool{
    p.components().any(|c|c.as_os_str().to_string_lossy().eq_ignore_ascii_case("appdata"))
}
/// Allocate an NTFS temporary directory outside Windows `AppData` so Windows 11
/// `StorageProviderSyncRootManager` ById/ByFolder readback and strict unregistration work.
#[doc(hidden)]
pub fn sync_root_tempdir(prefix:&str)->Result<tempfile::TempDir>{
    if let Ok(canon)=std::fs::canonicalize(std::env::temp_dir()){
        if !path_has_appdata_component(&canon)&&crate::managed_local_security::local_ntfs(&canon).is_ok(){
            return Ok(tempfile::Builder::new().prefix(prefix).tempdir_in(&canon)?);
        }
    }
    let profile=std::fs::canonicalize(std::env::var_os("USERPROFILE").context("USERPROFILE unavailable")?)?;
    ensure!(!path_has_appdata_component(&profile),"USERPROFILE resolves inside AppData");
    crate::managed_local_security::local_ntfs(&profile)?;
    let base=profile.join(".cloudsync-cf-tmp");
    if !base.exists(){
        let _=crate::managed_local_security::create_private(&base);
    }
    crate::managed_local_security::private_dir(&base)?;
    Ok(tempfile::Builder::new().prefix(prefix).tempdir_in(&base)?)
}
// REPARSE_POINT, OFFLINE, RECALL_ON_OPEN, and RECALL_ON_DATA_ACCESS.
const SPECIAL_ATTRS:u32=0x400|0x1000|0x40000|0x400000;
fn identity(p:&str,e:&Entry)->Result<Vec<u8>>{
    let b=serde_json::to_vec(&Identity{provider:"CloudSync.Native".into(),path:p.into(),entry:e.wire()})?;
    ensure!(b.len()<=4096,"Cloud Filter identity exceeds 4096 bytes");Ok(b)
}
fn directory_marker(id:&[u8])->bool{
    id==b"CloudSync.Directory.v1" || id==b"CloudSync.WPS.Directory.v1"
}
const EXCLUDED_ID:&[u8]=b"CloudSync.Excluded";
const RESIDENT_SYNCED_PREFIX_V1:&[u8]=b"CloudSync.Resident.v1:";
const RESIDENT_SYNCED_PREFIX_V2:&[u8]=b"CloudSync.Resident.v2:";
fn resident_synced_identity(hash:&str)->Result<Vec<u8>>{
    ensure!(crate::model::valid_hash(hash),"invalid resident synced hash");
    let mut out=Vec::with_capacity(RESIDENT_SYNCED_PREFIX_V2.len()+64);
    out.extend_from_slice(RESIDENT_SYNCED_PREFIX_V2);
    out.extend_from_slice(hash.to_ascii_lowercase().as_bytes());
    Ok(out)
}
pub(crate) fn parse_resident_hash(b:&[u8])->Option<&str>{
    let rest=b.strip_prefix(RESIDENT_SYNCED_PREFIX_V2)
        .or_else(||b.strip_prefix(RESIDENT_SYNCED_PREFIX_V1))?;
    if rest.len()!=64||!rest.iter().all(|c|matches!(c,b'0'..=b'9'|b'a'..=b'f')){return None;}
    std::str::from_utf8(rest).ok()
}
/// True when `p` is an active (non-excluded), fully-resident CloudSync
/// placeholder used for transformed or non-range-addressable synced files.
pub fn is_resident_placeholder(p:&Path)->bool{
    is_placeholder(p)
        && details(p).ok().flatten().is_some_and(|d|d.pin!=PIN_EXCLUDED&&parse_resident_hash(&d.identity).is_some())
        && local_thumbnail_available(p).unwrap_or(false)
}
/// Return the verified resident BLAKE3 digest only when `p` is a clean,
/// fully-on-disk, non-excluded `CloudSync.Resident.v2` (or legacy `v1`) placeholder matching `expected_size`.
pub(crate) fn resident_placeholder_clean_hash(p:&Path,expected_size:u64)->Result<Option<String>>{
    if !is_placeholder(p){return Ok(None);}
    let Some(d)=details(p)? else{return Ok(None);};
    let Some(hash)=parse_resident_hash(&d.identity) else{return Ok(None);};
    if d.pin==PIN_EXCLUDED||d.state!=1||d.size!=expected_size||d.on_disk!=expected_size{return Ok(None);}
    if !local_thumbnail_available(p).unwrap_or(false){return Ok(None);}
    Ok(Some(hash.to_owned()))
}
/// Mark a fully-resident local file (transformed, skipped-under-preprocessor,
/// or oversized-identity) as an in-sync `CloudSync.Resident.v2:<blake3>`
/// CFAPI placeholder without forcing "Always keep on this device" (`PIN_PINNED`),
/// so Explorer shows a hollow green checkmark instead of stuck sync arrows.
pub fn mark_resident_synced(p:&Path,expected:&Entry)->Result<bool>{
    ensure!(expected.kind=="file"&&crate::model::valid_hash(&expected.hash)&&!expected.file_key.is_empty(),"invalid resident sync expectation");
    if is_placeholder(p){
        if let Some(d)=details(p)?{
            if d.identity.starts_with(RESIDENT_SYNCED_PREFIX_V2)
                &&parse_resident_hash(&d.identity)==Some(expected.hash.as_str())
                &&d.size==expected.size&&d.on_disk==expected.size
                &&d.state==1&&d.pin!=PIN_EXCLUDED&&d.pin!=PIN_UNPINNED
                &&file_id(p)?==expected.file_key{
                refresh_verified_item(p);
                return Ok(true);
            }
        }
    }
    ensure!(local_thumbnail_available(p)?,"resident file is not fully local");
    let stamp=||->Result<(String,u64,u64)>{
        let m=std::fs::metadata(p)?;
        Ok((file_id(p)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
    };
    let before=stamp()?;
    ensure!(before.0==expected.file_key&&before.1==expected.size,"local file changed before resident mark");
    crate::model::verify_file(p,expected)?;
    ensure!(before==stamp()?,"local file changed during resident verification");
    let id=resident_synced_identity(&expected.hash)?;
    let (volume,file)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid local file identity"))?;
    let code=hr(unsafe{cs_mark_resident(wide(p).as_ptr(),id.as_ptr(),id.len() as u32,expected.size,before.2,u64::from_str_radix(volume,16)?,u64::from_str_radix(file,16)?)})?;
    ensure!(code==0,"resident placeholder mark declined");
    refresh_verified_item(p);
    Ok(true)
}
/// Revert a `CloudSync.Resident.v1` placeholder back to an ordinary file under
/// an exclusive handle while preserving exact file identity, size, and mtime.
pub fn revert_resident_exact(p:&Path,expected:&Entry)->Result<bool>{
    if !is_resident_placeholder(p){return Ok(false);}
    let (vol,fid)=conflict_fid(&expected.file_key)?;
    let code=hr(unsafe{cs_revert_resident_exact(wide(p).as_ptr(),vol,fid,expected.size,expected.modified)})?;
    Ok(code==0)
}
/// Probe one path for pending CFAPI / Shell status in O(1) without hydrating or reading bytes.
pub fn probe_pending_status(p:&Path,is_sync_root:bool)->crate::cloud::PendingProbe{
    let mut cf_mask=0u32;
    let mut shell_mask=0u32;
    let w=wide(p);
    let _=unsafe{cs_probe_cf_pending(w.as_ptr(),i32::from(is_sync_root),&mut cf_mask)};
    let _=unsafe{cs_shell_probe_pending(w.as_ptr(),&mut shell_mask)};
    crate::cloud::PendingProbe{
        cf_not_in_sync:(cf_mask&1)!=0,
        non_placeholder:(cf_mask&2)!=0,
        shell_sts_pending:(shell_mask&4)!=0,
        shell_provider_pending:(shell_mask&8)!=0,
    }
}
pub(crate) fn path_is_work_or_child(path:&Path)->bool{
    path.components().any(|c|matches!(c,std::path::Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK)))
}
pub(crate) fn is_local_excluded_handle(file:&std::fs::File)->bool{
    use std::os::windows::io::AsRawHandle;
    unsafe{cs_is_local_excluded_handle(file.as_raw_handle() as _)==0}
}
pub(crate) fn is_local_excluded_path(path:&Path)->bool{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,
    };
    let Ok(file)=std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
        .open(path)
    else{return false;};
    is_local_excluded_handle(&file)
}
fn is_shared_state_metadata(name:&str)->bool{
    matches!(name,"state.db"|"state.db-wal"|"state.db-shm"|"state.db-journal"|".cloudsync-state-v1")
}
fn is_persistent_work_file(name:&str)->bool{
    let low=name.to_ascii_lowercase();
    low=="instance.lock"
        ||low.ends_with(".lock")
        ||low.ends_with(".json")
        ||low.ends_with(".db")
        ||low.ends_with(".db-wal")
        ||low.ends_with(".db-shm")
        ||low.ends_with(".db-journal")
        ||low.ends_with(".txt")
}
/// Mark `<root>/.cloudsync-work` and its persistent metadata subdirectories/files
/// as local-only `CloudSync.Excluded` placeholders so Explorer displays the
/// excluded badge instead of a stuck syncing icon. Transient staging/hardlink
/// files are never converted.
pub(crate) fn exclude_internal_work_dir(root:&Path)->u32{
    use std::os::windows::fs::MetadataExt;
    if !owned_root(root).unwrap_or(false){return 0;}
    let work=root.join(crate::model::WORK);
    let Ok(wm)=std::fs::symlink_metadata(&work) else{return 0;};
    if !wm.is_dir()||wm.file_type().is_symlink()||((wm.file_attributes()&0x400)!=0&&!is_local_excluded_path(&work)){
        return 0;
    }
    const MAX_TARGETS:usize=128;
    let mut targets=vec![work.clone()];
    if let Ok(entries)=std::fs::read_dir(&work){
        for entry in entries.flatten(){
            if targets.len()>=MAX_TARGETS{break;}
            let p=entry.path();
            let Ok(m)=std::fs::symlink_metadata(&p) else{continue;};
            if m.file_type().is_symlink(){continue;}
            if (m.file_attributes()&0x400)!=0&&!is_local_excluded_path(&p){continue;}
            let name=entry.file_name().to_string_lossy().into_owned();
            if m.is_dir(){
                targets.push(p.clone());
                if name.eq_ignore_ascii_case(crate::model::INTERNAL_INDEX){
                    if let Ok(children)=std::fs::read_dir(&p){
                        for child in children.flatten(){
                            if targets.len()>=MAX_TARGETS{break;}
                            let cp=child.path();
                            let Ok(cm)=std::fs::symlink_metadata(&cp) else{continue;};
                            if cm.file_type().is_symlink(){continue;}
                            if (cm.file_attributes()&0x400)!=0&&!is_local_excluded_path(&cp){continue;}
                            let cname=child.file_name().to_string_lossy().into_owned();
                            if cname.to_ascii_lowercase().ends_with(".tmp"){continue;}
                            // Shared authority names qualify only inside the exact
                            // current owned index, not a work-like directory name.
                            if is_shared_state_metadata(&cname){
                                let owned_index=crate::model::prepare_state_directory(root,&p,false)
                                    .ok().is_some_and(|(actual,internal)|internal&&actual==p);
                                if !owned_index||!cm.is_file(){continue;}
                            }
                            if cm.is_dir()||cm.is_file(){
                                targets.push(cp);
                            }
                        }
                    }
                }
            }else if m.is_file()&&is_persistent_work_file(&name)&&!is_shared_state_metadata(&name){
                targets.push(p);
            }
        }
    }
    let root_w=wide(root);
    let mut updated=0u32;
    for item in targets{
        if is_local_excluded_path(&item)&&!probe_pending_status(&item,false).is_pending(){
            continue;
        }
        let item_hr=unsafe{cs_mark_work_item_excluded(root_w.as_ptr(),wide(&item).as_ptr())};
        if item_hr>=0{
            shell_feedback_status(&item,crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Excluded));
            updated=updated.saturating_add(1);
        }
    }
    if updated>0{
        notify_sync_result(&work);
        notify_sync_result(root);
    }
    updated
}
/// O(1) check on the sync root and selected top-level folders (or up to 64
/// immediate top-level children when `selected_dirs` is empty).
/// Returns `None` immediately when every probed path reports clean/synced.
pub fn root_or_selected_pending(root:&Path,selected_dirs:&[std::path::PathBuf])->Option<Vec<(std::path::PathBuf,crate::cloud::PendingProbe)>>{
    let _=exclude_internal_work_dir(root);
    let mut pending=Vec::new();
    let root_probe=probe_pending_status(root,true);
    if root_probe.is_pending(){pending.push((root.to_path_buf(),root_probe));}
    if !selected_dirs.is_empty(){
        for dir in selected_dirs{
            let probe=probe_pending_status(dir,false);
            if probe.is_pending(){pending.push((dir.clone(),probe));}
        }
    }else if let Ok(entries)=std::fs::read_dir(root){
        for entry in entries.flatten().take(64){
            if entry.file_name().to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){continue;}
            let child=entry.path();
            if let Ok(m)=std::fs::symlink_metadata(&child){
                use std::os::windows::fs::MetadataExt;
                if m.file_type().is_symlink()||((m.file_attributes()&0x400)!=0&&!is_placeholder(&child)){continue;}
            }
            let probe=probe_pending_status(&child,false);
            if probe.is_pending(){pending.push((child,probe));}
        }
    }
    if pending.is_empty(){None}else{Some(pending)}
}
pub(crate) fn settle_synced_directory_now(name:&str,path:&Path,key:&str)->Result<()>{
    DirectoryFeedback::default().force_settle(name,path,key)
}
/// Shared cross-driver bounded pending-root audit + auto-heal sweep.
/// Used by CloudSync Server (`Provider`), Restic, Direct, OneDrive, and Google Drive.
/// Performs an O(1) root probe first; only walks pending subdirectories when needed.
/// Never mutates remote state and never marks dirty or untracked files in-sync.
#[allow(clippy::too_many_arguments)]
pub fn audit_pending_generic(
    driver:&str,
    root:&Path,
    rules:&crate::exclusions::Rules,
    scheduler:&mut crate::cloud::PendingAuditScheduler,
    force:bool,
    lookup_baseline:impl Fn(&str)->Option<Entry>,
    file_badge_mask:impl Fn(&str)->u32,
    dir_badge_mask:impl Fn(&str)->u32,
    settle_dir:impl Fn(&str,&Path,&str)->Result<()>,
)->crate::cloud::PendingAuditOutcome{
    use std::collections::BTreeSet;
    use std::time::Instant;
    let mut outcome=crate::cloud::PendingAuditOutcome::default();
    let now=Instant::now();
    if !force&&!scheduler.should_run(now){return outcome;}
    if !owned_root(root).unwrap_or(false){
        scheduler.record_clean(now);
        return outcome;
    }
    if root_or_selected_pending(root,&[]).is_none(){
        scheduler.record_clean(now);
        return outcome;
    }
    outcome.pending_detected=true;
    let mut stack:Vec<(String,std::path::PathBuf)>=vec![(String::new(),root.to_path_buf())];
    let mut dirs_to_settle:Vec<(String,std::path::PathBuf,String)>=Vec::new();
    let mut blocked_dirs:BTreeSet<String>=BTreeSet::new();
    let mark_ancestors_blocked=|rel:&str,blocked:&mut BTreeSet<String>|{
        let mut cur=rel;
        while let Some((parent,_))=cur.rsplit_once('/'){
            if !blocked.insert(parent.to_owned()){break;}
            cur=parent;
        }
    };
    const BUDGET:usize=4096;
    let mut visited=0usize;
    while let Some((rel_dir,abs_dir))=stack.pop(){
        if visited>=BUDGET{outcome.needs_resync=true;break;}
        let Ok(entries)=std::fs::read_dir(&abs_dir) else{continue};
        if !rel_dir.is_empty(){
            if let Ok(dm)=std::fs::symlink_metadata(&abs_dir){
                if dm.is_dir()&&!dm.file_type().is_symlink()&&!rules.excludes(&rel_dir){
                    let key=crate::model::file_key(&abs_dir,&dm);
                    if !key.is_empty(){dirs_to_settle.push((rel_dir.clone(),abs_dir.clone(),key));}
                }
            }
        }
        for entry in entries.flatten(){
            if visited>=BUDGET{outcome.needs_resync=true;break;}
            visited+=1;
            let fname=entry.file_name();
            if fname.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){continue;}
            let path=entry.path();
            let Ok(rel_os)=path.strip_prefix(root) else{continue};
            let Some(rel_raw)=rel_os.to_str() else{continue};
            let rel=rel_raw.replace('\\',"/");
            if !valid_path(&rel)||crate::model::has_reserved_dot_segment(&rel){continue;}
            let Ok(meta)=std::fs::symlink_metadata(&path) else{continue};
            if meta.file_type().is_symlink(){continue;}
            if rules.excludes(&rel){
                if matches!(shell_processor_badges(&path,0),Ok(true)){
                    outcome.healed_badges=outcome.healed_badges.saturating_add(1);
                }
                if probe_pending_status(&path,false).is_pending(){
                    shell_feedback_status(&path,crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Excluded));
                    outcome.healed_excluded=outcome.healed_excluded.saturating_add(1);
                }
                continue;
            }
            if meta.is_dir(){
                // Once pending was detected at root/top-level, descend into
                // non-excluded subdirectories within BUDGET without pruning on
                // intermediate folder state (an IN_SYNC parent can still hold a
                // pending grandchild).
                stack.push((rel,path));
                continue;
            }
            if !meta.is_file(){continue;}
            if !probe_pending_status(&path,false).is_pending(){continue;}
            let Some(base)=lookup_baseline(&rel).filter(|b|b.kind=="file") else{
                outcome.needs_resync=true;
                mark_ancestors_blocked(&rel,&mut blocked_dirs);
                continue;
            };
            if is_placeholder(&path){
                if let Ok(Some(d))=details(&path){
                    if d.pin==PIN_EXCLUDED||d.identity==EXCLUDED_ID{continue;}
                    if d.state==1&&(parse_resident_hash(&d.identity)==Some(base.hash.as_str())||parse(&d.identity).is_ok()||parse_restic(&d.identity).is_ok()){
                        if refresh_verified_item(&path){
                            outcome.healed_files=outcome.healed_files.saturating_add(1);
                        }
                        continue;
                    }
                    if d.state==0{
                        outcome.needs_resync=true;
                        mark_ancestors_blocked(&rel,&mut blocked_dirs);
                        continue;
                    }
                }
            }
            let key=crate::model::file_key(&path,&meta);
            let mtime=meta.modified().ok().and_then(|t|t.duration_since(UNIX_EPOCH).ok()).map(|d|d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default();
            if key.is_empty()||meta.len()!=base.size||(!base.file_key.is_empty()&&key!=base.file_key)||(base.modified!=0&&mtime!=base.modified){
                outcome.needs_resync=true;
                mark_ancestors_blocked(&rel,&mut blocked_dirs);
                continue;
            }
            let mut expected=base.clone();
            if expected.file_key.is_empty(){expected.file_key=key;}
            if !crate::model::valid_hash(&expected.hash){
                outcome.needs_resync=true;
                mark_ancestors_blocked(&rel,&mut blocked_dirs);
                continue;
            }
            if matches!(mark_resident_synced(&path,&expected),Ok(true)){
                outcome.healed_files=outcome.healed_files.saturating_add(1);
                let mask=file_badge_mask(&rel);
                if matches!(shell_processor_badges(&path,mask),Ok(true)){
                    outcome.healed_badges=outcome.healed_badges.saturating_add(1);
                }
            }else{
                outcome.needs_resync=true;
                mark_ancestors_blocked(&rel,&mut blocked_dirs);
            }
        }
    }
    dirs_to_settle.sort_by(|a,b|b.0.matches('/').count().cmp(&a.0.matches('/').count()));
    for (rel_dir,abs_dir,key) in dirs_to_settle{
        if blocked_dirs.contains(&rel_dir){continue;}
        if settle_dir(&rel_dir,&abs_dir,&key).is_ok(){
            outcome.healed_dirs=outcome.healed_dirs.saturating_add(1);
        }
        let dmask=dir_badge_mask(&rel_dir);
        if matches!(shell_processor_badges(&abs_dir,dmask),Ok(true)){
            outcome.healed_badges=outcome.healed_badges.saturating_add(1);
        }
    }
    if let Some(remaining)=root_or_selected_pending(root,&[]){
        outcome.remaining_pending=remaining.into_iter().map(|_|".".to_owned()).collect();
        scheduler.record_unresolved(now);
    }else{
        scheduler.record_healed(now);
    }
    crate::cloud::emit_pending_audit_notice(driver,&outcome);
    outcome
}
struct Details{identity:Vec<u8>,state:i32,size:u64,on_disk:u64,pin:i32}
fn details(p:&Path)->Result<Option<Details>>{
    let mut b=vec![0;4096];let mut n=0;let mut state=0;let mut size=0;let mut on_disk=0;let mut pinned=0;
    let status=hr(unsafe{cs_query(wide(p).as_ptr(),b.as_mut_ptr(),b.len() as u32,&mut n,&mut state,&mut size,&mut on_disk,&mut pinned)})?;
    if status==1{return Ok(None);}
    ensure!(n<=4096,"invalid placeholder identity");b.truncate(n as usize);
    Ok(Some(Details{identity:b,state,size,on_disk,pin:pinned}))
}
fn query(p:&Path)->Result<Option<(Vec<u8>,bool)>>{
    Ok(details(p)?.map(|d|(d.identity,d.state==1&&d.pin!=3)))
}
pub fn placeholder_on_disk_bytes(p:&Path)->Result<Option<u64>>{Ok(details(p)?.map(|d|d.on_disk))}
/// A local upload may consume only a fully resident placeholder with a
/// CloudSync file identity, not a namespace/projection marker, foreign
/// provider's item or a placeholder that requires recall. The upload source
/// guard also checks exact native identity, root ownership and occupancy.
pub(crate) fn qualified_resident_upload_placeholder(p:&Path,expected_size:u64)->Result<bool>{
    if !is_placeholder(p){return Ok(false)}
    let Some(d)=details(p)? else{return Ok(false)};
    if !(0..=4).contains(&d.pin)||d.pin==PIN_EXCLUDED||d.identity==EXCLUDED_ID||
        directory_marker(&d.identity)||d.size!=expected_size||d.on_disk!=expected_size{return Ok(false)}
    let owned=parse_resident_hash(&d.identity).is_some()||parse(&d.identity).is_ok()||
        parse_wps(&d.identity).is_ok()||parse_restic(&d.identity).is_ok();
    if !owned{return Ok(false)}
    local_thumbnail_available(p)
}
pub(crate) fn synced_directory_marker(p:&Path)->Result<bool>{
    Ok(is_placeholder(p) && details(p)?.is_some_and(|d|d.pin!=3 && directory_marker(&d.identity)))
}
/// Local thumbnail generation is allowed only when opening data cannot fetch
/// cloud content. Metadata and Cloud Filter info are read without hydration.
pub fn local_thumbnail_available(p:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_local_data_available(wide(p).as_ptr())})?==0)
}
pub fn placeholder_is_pinned(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==1))}
pub fn explorer_registered(p:&Path)->Result<bool>{Ok(hr(unsafe{cs_shell_registered(wide(p).as_ptr())})?==0)}
pub fn repair_sync_root_acl(root:&Path,sid:&str)->Result<()>{
    let sid_w:Vec<u16>=sid.encode_utf16().chain(Some(0)).collect();
    hr(unsafe{cs_shell_repair_sync_root_acl(wide(root).as_ptr(),sid_w.as_ptr())})?;
    Ok(())
}
pub fn placeholder_is_excluded(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==3))}
// ID1 requires both the pin and the original exclusion marker to be gone.
// A non-placeholder result must identify an ordinary non-reparse item, not
// an unavailable or ambiguous Cloud Filter observation.
pub(crate) fn joint_scope_pin_observation(p:&Path)->Result<Option<bool>>{
    use std::os::windows::fs::MetadataExt;
    match details(p)?{
        Some(d)=>{
            ensure!((0..=4).contains(&d.pin),"unknown Cloud Filter pin state");
            Ok(Some(d.pin==3||d.identity==EXCLUDED_ID))
        }
        None=>{
            let m=std::fs::symlink_metadata(p)?;
            ensure!((m.is_file()||m.is_dir())&&!m.file_type().is_symlink()&&
                m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,
                "joint scope ordinary item cannot be confirmed");
            Ok(None)
        }
    }
}
// Explorer feedback is advisory: report one fixed diagnostic per failure
// class in this process, without a path, raw error, or sync-result change.
fn shell_feedback_first_failure(status:i32,reported:&std::sync::atomic::AtomicBool)->bool{
    status<0&&!reported.swap(true,std::sync::atomic::Ordering::Relaxed)
}
static SHELL_REFRESH_FAILURE_REPORTED:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
static SHELL_STATUS_FAILURE_REPORTED:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
#[test]
fn explorer_feedback_reports_only_first_failure_per_class(){
    let refresh=std::sync::atomic::AtomicBool::new(false);
    let status=std::sync::atomic::AtomicBool::new(false);
    assert!(!shell_feedback_first_failure(0,&refresh));
    assert!(!shell_feedback_first_failure(1,&refresh));
    assert!(shell_feedback_first_failure(-1,&refresh));
    assert!(!shell_feedback_first_failure(-1,&refresh));
    assert!(!shell_feedback_first_failure(0,&refresh));
    assert!(shell_feedback_first_failure(-1,&status));
    assert!(!shell_feedback_first_failure(-1,&status));
}

/// Volatile Explorer row status: no persistent file or remote state is written.
pub fn notify_sync_result(p:&Path){
    let result=unsafe{cs_notify_sync_result(wide(p).as_ptr())};
    if shell_feedback_first_failure(result,&SHELL_REFRESH_FAILURE_REPORTED){
        use std::io::Write;
        let _=writeln!(std::io::stderr().lock(),"Explorer refresh request failed; display feedback only.");
    }
}
fn publish_inclusion(path:&Path,exclude:bool){
    use crate::cloud::{ShellFeedbackState,ShellSyncState};
    shell_feedback_status(path,if exclude{ShellFeedbackState::Legacy(ShellSyncState::Excluded)}else{ShellFeedbackState::Included});
}
pub fn shell_transfer_progress(p:&Path,completed:u64,total:u64,active:bool)->Result<()>{
    shell_display_transfer(p,completed,total,active,false)
}
pub(crate) fn shell_display_transfer(p:&Path,completed:u64,total:u64,active:bool,upload:bool)->Result<()>{
    // Explorer can aggregate a child's exclusion onto an included parent.
    if active && completed==0 && total>0 && p.is_dir()
        && matches!(shell_read_sync_flags(p),Ok(Some(flags)) if flags&0x100!=0)
        && matches!(placeholder_is_excluded(p),Ok(None|Some(false))){
        publish_inclusion(p,false);
    }
    let phase=if !active{0}else if upload{2}else{1};
    hr(unsafe{cs_shell_transfer_progress(wide(p).as_ptr(),completed,total,phase)})?;Ok(())
}
pub fn shell_sync_status(p:&Path,state:crate::cloud::ShellSyncState){
    shell_feedback_status(p,crate::cloud::ShellFeedbackState::Legacy(state));
}
/// Publish provider-owned preprocessor icons (`#241..#246`) on a file or directory
/// inside an owned CloudSync sync root without clobbering exclusion/error/meter badges.
/// Bits: 1=crypt, 2=compress, 4=pack, 8=preview, 16=split, 32=decrypt-error.
/// Returns `Ok(true)` only when Explorer accepted the property update (`S_OK`).
pub fn shell_processor_badges(p:&Path,mask:u32)->Result<bool>{
    let code=hr(unsafe{cs_shell_processor_badges(wide(p).as_ptr(),mask & 63)})?;
    Ok(code==0)
}
pub(super) fn shell_feedback_status(p:&Path,state:crate::cloud::ShellFeedbackState){
    let result=unsafe{cs_shell_sync_status(wide(p).as_ptr(),state.native_code())};
    if shell_feedback_first_failure(result,&SHELL_STATUS_FAILURE_REPORTED){
        use std::io::Write;
        let _=writeln!(std::io::stderr().lock(),"Explorer status update failed; display feedback only.");
    }
}
/// Call only after a backend has verified the current version and physical
/// identity. The volatile tuple can outlive the process even if Explorer no
/// longer returns the transfer flags. Refresh that view in both cases.
pub(crate) fn refresh_verified_item(p:&Path)->bool{
    let status=unsafe{cs_shell_sync_status(wide(p).as_ptr(),crate::cloud::ShellFeedbackState::VerifiedCurrent.native_code())};
    // The native property writer already invalidates the exact shell
    // item. Only a failed write needs the independent refresh fallback.
    if status<0 { notify_sync_result(p); }
    status>=0
}

pub fn shell_read_sync_flags(p:&Path)->Result<Option<u32>>{
    let mut value=0;let code=hr(unsafe{cs_shell_read_sync_flags(wide(p).as_ptr(),&mut value)})?;
    Ok((code==0).then_some(value))
}
/// Read the same native Shell property store consumed by Explorer. Values are
/// actual bytes up to UINT32_MAX; larger transfers use a bounded ppm ratio.
pub fn shell_read_transfer_progress(p:&Path)->Result<Option<(u64,u64)>>{
    let (mut completed,mut total,mut active)=(0,0,0);
    hr(unsafe{cs_shell_read_transfer_progress(wide(p).as_ptr(),&mut completed,&mut total,&mut active)})?;
    Ok((active!=0).then_some((completed,total)))
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct SyncRootQueryReport{
    pub expected_id:String,
    pub registry_present:bool,
    pub registry_hr:u32,
    pub cf_owned:bool,
    pub cf_owned_hr:u32,
    pub cf_definitely_absent:bool,
    #[serde(default)]
    pub cf_provider_status:Option<u32>,
    #[serde(default)]
    pub cf_provider_status_hr:u32,
    pub by_id_found:bool,
    pub by_id_hr:u32,
    pub by_id_id:String,
    pub by_id_path:String,
    pub by_id_display_name:String,
    pub by_id_icon_resource:String,
    #[serde(default)]
    pub icon_resource_valid:bool,
    pub by_id_version:String,
    pub by_id_property_ids:Vec<i32>,
    pub by_folder_found:bool,
    pub by_folder_hr:u32,
    pub by_folder_id:String,
    pub by_folder_path:String,
    pub by_folder_property_ids:Vec<i32>,
    #[serde(default)]
    pub shell_fqid:String,
    #[serde(default)]
    pub shell_provider_state:Option<u32>,
    #[serde(default)]
    pub shell_placeholder_status:Option<u32>,
    #[serde(default)]
    pub sample_child_rel:String,
    #[serde(default)]
    pub sample_child_is_placeholder:Option<bool>,
    #[serde(default)]
    pub sample_child_fqid:String,
    #[serde(default)]
    pub sample_child_provider_state:Option<u32>,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct CustomStateEntry{
    pub id:i32,
    pub id_raw:String,
    pub value:String,
    pub icon_reference:String,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct ShellItemProperties{
    pub placeholder_status:Option<u32>,
    pub provider_state:Option<u32>,
    pub sync_transfer_status:Option<u32>,
    pub transfer_progress:Option<[u64;2]>,
    pub custom_provider_fqid:String,
    pub custom_states:Vec<CustomStateEntry>,
}
pub fn shell_notification_stats(reset:bool)->Result<(u64,u64)>{
    let (mut items,mut dirs)=(0u64,0u64);
    hr(unsafe{cs_shell_notification_stats(&mut items,&mut dirs,i32::from(reset))})?;
    Ok((items,dirs))
}
pub fn shell_query_sync_root(root:&Path)->Result<SyncRootQueryReport>{
    let w=wide(root);
    let mut buf=vec![0u8;65536];
    let mut written=0u32;
    hr(unsafe{cs_shell_query_sync_root(w.as_ptr(),buf.as_mut_ptr(),buf.len() as u32,&mut written)})?;
    buf.truncate(written as usize);
    Ok(serde_json::from_slice(&buf)?)
}
/// Verify (and optionally force-refresh) Explorer SyncRoot registration for a
/// CFAPI-owned root without elevating. Returns `(hresult, repaired_flags)`.
pub fn verify_and_repair_explorer_sync_root(root:&Path,force:bool)->(i32,i32){
    let w=wide(root);
    let mut repaired=0i32;
    let hr=unsafe{
        if force{
            cs_shell_force_repair_sync_root(w.as_ptr(),1,0,&mut repaired)
        }else{
            cs_shell_verify_and_repair_sync_root(w.as_ptr(),1,0,&mut repaired)
        }
    };
    (hr,repaired)
}
/// Explicit read-only diagnosis of the exact existing legacy or V2 root.
/// Unknown is not proven absence; no status permits migration or deletion.
#[derive(Clone,Copy,Debug,Serialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub enum ExplorerSchemaStatus {
    Unknown, LegacyNoDefinitions, LegacyScopeOnly, JointV2Empty,
    JointV2Complete, JointV2ResourceUnavailable,
}
fn explorer_schema_result(hr:i32,status:u32)->ExplorerSchemaStatus {
    if hr!=0{return ExplorerSchemaStatus::Unknown;}
    match status{
        1=>ExplorerSchemaStatus::LegacyNoDefinitions,
        2=>ExplorerSchemaStatus::LegacyScopeOnly,
        3=>ExplorerSchemaStatus::JointV2Empty,
        4=>ExplorerSchemaStatus::JointV2Complete,
        5=>ExplorerSchemaStatus::JointV2ResourceUnavailable,
        _=>ExplorerSchemaStatus::Unknown,
    }
}
#[derive(Debug,Serialize)]
pub struct ExplorerSchemaReport {
    pub status:ExplorerSchemaStatus,
    pub native_hresult:String,
    pub registration_changed:bool,
    pub local_files_changed:bool,
    pub badge_publication_confirmed:bool,
    pub next_action:&'static str,
}
pub fn shell_explorer_schema_status(root:&Path)->Result<ExplorerSchemaReport>{
    ensure!(root.is_absolute(),"Explorer schema inspection requires an absolute existing root path");
    let mut code=0u32;
    let result=unsafe{cs_shell_explorer_schema_status(wide(root).as_ptr(),&mut code)};
    let status=explorer_schema_result(result,code);
    let next_action=match status{
        ExplorerSchemaStatus::JointV2Complete=>"schema_verified_only",
        ExplorerSchemaStatus::JointV2ResourceUnavailable=>"check_current_installed_resources",
        ExplorerSchemaStatus::LegacyNoDefinitions|ExplorerSchemaStatus::LegacyScopeOnly|ExplorerSchemaStatus::JointV2Empty=>"preserve_root_verified_upgrade_required",
        ExplorerSchemaStatus::Unknown=>"preserve_root_inspect_registration",
    };
    Ok(ExplorerSchemaReport{status,native_hresult:format!("0x{:08X}",result as u32),
        registration_changed:false,local_files_changed:false,badge_publication_confirmed:false,next_action})
}
#[cfg(test)]
#[test]
fn explorer_schema_status_never_infers_legacy_or_v2_from_failed_read(){
    use ExplorerSchemaStatus as S;
    assert_eq!(explorer_schema_result(0,1),S::LegacyNoDefinitions);
    assert_eq!(explorer_schema_result(0,2),S::LegacyScopeOnly);
    assert_eq!(explorer_schema_result(0,3),S::JointV2Empty);
    assert_eq!(explorer_schema_result(0,4),S::JointV2Complete);
    assert_eq!(explorer_schema_result(0,5),S::JointV2ResourceUnavailable);
    assert_eq!(explorer_schema_result(0,6),S::Unknown);
    for status in 0..=5 {
        assert_eq!(explorer_schema_result(1,status),S::Unknown);
        assert_eq!(explorer_schema_result(0x80070490u32 as i32,status),S::Unknown);
    }
}
/// Diagnostic snapshot only: a missing or partial custom-state vector is not proof of absence or a publication ACK.
pub fn shell_read_item_properties(p:&Path)->Result<ShellItemProperties>{
    let w=wide(p);
    let mut buf=vec![0u8;65536];
    let mut written=0u32;
    hr(unsafe{cs_shell_read_item_properties(w.as_ptr(),buf.as_mut_ptr(),buf.len() as u32,&mut written)})?;
    buf.truncate(written as usize);
    Ok(serde_json::from_slice(&buf)?)
}
// Strict ACK-only observer. S_FALSE is a malformed/unknown vector, never
// absence or an eligible transient recovery; native read errors propagate.
fn shell_read_joint_custom_states(root:&Path,path:&Path)->Result<Option<Vec<CustomStateEntry>>>{
    let r=wide(root);let w=wide(path);
    let mut bytes=vec![0u8;65536];let mut written=0u32;
    let result=unsafe{cs_shell_read_joint_custom_states(r.as_ptr(),w.as_ptr(),bytes.as_mut_ptr(),bytes.len() as u32,&mut written)};
    decode_joint_custom_states(result,written,&bytes)
}
fn decode_joint_custom_states(result:i32,written:u32,bytes:&[u8])->Result<Option<Vec<CustomStateEntry>>>{
    if hr(result)?!=0{return Ok(None)}
    if written==0||written as usize>bytes.len(){return Ok(None)}
    // None is malformed/unqualified and cannot ACK or mint recovery. Some([])
    // is reserved for the native strict authenticated serialized empty shape.
    let bytes=&bytes[..written as usize];
    Ok(match serde_json::from_slice::<Vec<CustomStateEntry>>(bytes){
        Ok(entries) if !entries.is_empty()||bytes==b"[]" => Some(entries),
        _ => None,
    })
}
#[cfg(test)]
#[test]
fn strict_ack_readback_unavailable_is_error_and_malformed_is_not_a_recovery(){
    let valid=br#"[{"id":1,"id_raw":"1","value":"shape fixture","icon_reference":"fixture,-202"}]"#;
    let exact=decode_joint_custom_states(0,valid.len() as u32,valid).unwrap().unwrap();
    assert_eq!(exact.len(),1);assert_eq!(exact[0].id_raw,"1");
    // ERROR_NOT_READY (native explicit missing property blob) and genuine
    // failed HRESULT remain errors for the same-process one-use recovery.
    for h in [0x80070015u32,0x80004005u32]{
        assert!(decode_joint_custom_states(h as i32,valid.len() as u32,valid).is_err());
    }
    // S_FALSE, wrong successful code, missing/invalid/truncated shape cannot
    // produce an ACK vector or a terminal recovery witness.
    assert!(decode_joint_custom_states(1,valid.len() as u32,valid).unwrap().is_none());
    assert!(decode_joint_custom_states(2,valid.len() as u32,valid).unwrap().is_none());
    assert!(decode_joint_custom_states(0,0,valid).unwrap().is_none());
    assert!(decode_joint_custom_states(0,valid.len() as u32+1,valid).unwrap().is_none());
    assert!(decode_joint_custom_states(0,4,b"junk").unwrap().is_none());
    assert_eq!(decode_joint_custom_states(0,2,b"[]").unwrap(),Some(Vec::new()));
    assert!(decode_joint_custom_states(0,3,b"[] ").unwrap().is_none());
    assert!(decode_joint_custom_states(1,2,b"[]").unwrap().is_none());
}
pub fn shell_joint_schema_qualified(root:&Path)->Result<bool>{
    Ok(joint_generation(root)?.is_some())
}
fn joint_generation(root:&Path)->Result<Option<[u8;16]>>{
    let mut generation=[0;16];
    let result=unsafe{cs_shell_joint_generation(wide(root).as_ptr(),generation.as_mut_ptr())};
    // WinRT returns HRESULT_FROM_WIN32(ERROR_NOT_FOUND) for an ordinary,
    // unregistered workspace. Other lookup failures must still propagate.
    if result as u32==0x80070490{return Ok(None);}
    let code=hr(result)?;
    Ok((code==0 && generation!=[0;16]).then_some(generation))
}
/// Read-only observed V3 wire/schema/root tuple, not a registration or native
/// write grant. None is unknown/unqualified; never a proof of absence.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct JointV3RegistrationObservation{
    pub(crate) generation:[u8;16],
    pub(crate) root_volume:u64,
    pub(crate) root_file:u64,
}
pub(crate) fn shell_observe_joint_v3_registration(root:&Path)->Result<Option<JointV3RegistrationObservation>>{
    let(mut generation,mut root_volume,mut root_file)=([0u8;16],0u64,0u64);
    let result=unsafe{cs_shell_observe_joint_v3_registration(wide(root).as_ptr(),generation.as_mut_ptr(),&mut root_volume,&mut root_file)};
    if result as u32==0x80070490{return Ok(None);}
    let code=hr(result)?;
    Ok((code==0&&generation!=[0;16]&&root_volume!=0&&root_file!=0)
        .then_some(JointV3RegistrationObservation{generation,root_volume,root_file}))
}
pub fn shell_publish_joint_vector(root:&Path,path:&Path,root_volume:u64,root_file:u64,volume:u64,file:u64,is_directory:bool,resources:&[(u8,u16)])->Result<()>{
    let generation=joint_generation(root)?.context("missing joint registration")?;
    publish_in_generation(root,path,&generation,root_volume,root_file,volume,file,is_directory,resources)
}
fn publish_in_generation(root:&Path,path:&Path,generation:&[u8;16],root_volume:u64,root_file:u64,volume:u64,file:u64,is_directory:bool,resources:&[(u8,u16)])->Result<()>{
    ensure!(!resources.is_empty()&&resources.len()<=6,"joint custom property count out of bounds");
    let prop_ids:Vec<u8>=resources.iter().map(|(p,_)|*p).collect();
    let icon_ids:Vec<u16>=resources.iter().map(|(_,i)|*i).collect();
    let code=hr(unsafe{cs_shell_publish_joint_vector(
        wide(root).as_ptr(),wide(path).as_ptr(),generation.as_ptr(),root_volume,root_file,volume,file,i32::from(is_directory),
        prop_ids.as_ptr(),icon_ids.as_ptr(),resources.len() as u32
    )})?;
    ensure!(code==0,"joint custom property vector qualification declined (S_FALSE)");
    Ok(())
}

/// Result of one Files-On-Demand pin/availability reconciliation pass.
#[derive(Clone,Debug,Default)]
pub struct PinReconcileStats{
    pub examined:u32,pub hydrated:u32,pub dehydrated:u32,
    pub skipped_dirty:u32,pub skipped_not_synced:u32,pub skipped_excluded:u32,
    pub errors:u32,pub messages:Vec<String>,
}
impl PinReconcileStats{
    pub fn changed(&self)->bool{self.hydrated>0||self.dehydrated>0}
    fn note_error(&mut self,message:String){
        self.errors=self.errors.saturating_add(1);
        if self.messages.len()<8{self.messages.push(message);}
    }
}
const PIN_UNSPECIFIED:i32=0;
const PIN_PINNED:i32=1;
const PIN_UNPINNED:i32=2;
const PIN_EXCLUDED:i32=3;
const PIN_INHERIT:i32=4;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum PinAction{None,Hydrate,Dehydrate,SkipDirty,SkipNotSynced,SkipExcluded}
/// Decide the availability action from a placeholder's pin and in-sync state.
///
/// Explorer only sets the pinned/unpinned intent; it does not hydrate or
/// dehydrate anything for the provider. A pinned placeholder missing data must
/// be hydrated; an unpinned, clean, fully-dehydrated-candidate file may be
/// dehydrated. Dirty (state 0) files are never dehydrated because their local
/// edits exist only on this disk. State 2 means the platform cleared the
/// in-sync bit without modifying data (typically after a rename): hydration is
/// safe, but dehydration must wait until the sync engine has re-identified and
/// re-marked the placeholder. Explicit pinned/unpinned/excluded states win over
/// inherited directory intent; an unpinned directory only applies to children
/// whose pin state is explicitly CF_PIN_STATE_INHERIT, so opening a file in a
/// freed folder does not immediately re-dehydrate it after hydration.
fn pin_action(explicit:i32,state:i32,size:u64,on_disk:u64,inherited:Option<i32>)->PinAction{
    let pin=match explicit{
        PIN_PINNED|PIN_UNPINNED|PIN_EXCLUDED=>explicit,
        PIN_INHERIT=>inherited.unwrap_or(PIN_UNSPECIFIED),
        _=>match inherited{Some(PIN_EXCLUDED)=>PIN_EXCLUDED,Some(PIN_PINNED)=>PIN_PINNED,_=>PIN_UNSPECIFIED},
    };
    match pin{
        PIN_EXCLUDED=>PinAction::SkipExcluded,
        PIN_PINNED=>if on_disk<size{PinAction::Hydrate}else{PinAction::None},
        PIN_UNPINNED=>match state{
            0=>PinAction::SkipDirty,
            1=>if on_disk>0&&size>0{PinAction::Dehydrate}else{PinAction::None},
            2=>PinAction::SkipNotSynced,
            _=>PinAction::None,
        },
        _=>PinAction::None,
    }
}
/// Reconcile the Explorer "Always keep on this device" / "Free up space"
/// intents for every Cloud Filter placeholder below `root`.
///
/// Cloud Filter has no pin/unpin callback: the Shell only changes the pin state
/// and the provider must poll. This walk is deliberately read-mostly (one
/// placeholder query per entry) so agents can call it every second alongside
/// their normal synchronization loop and while paused. One bad file never
/// stops the rest of the tree; errors are counted and the first few messages
/// are returned for rate-limited logging by the caller. Excluded placeholders
/// are left untouched. Directories are not dehydrated directly: their pinned
/// attribute (or an explicitly pinned placeholder directory) is inherited by
/// children as described in `pin_action`.
pub fn reconcile_pin_states(root:&Path)->Result<PinReconcileStats>{
    use std::os::windows::fs::MetadataExt;
    let mut stats=PinReconcileStats::default();
    fn dir_intent(attrs:u32,incoming:Option<i32>)->Option<i32>{
        if attrs&0x80000!=0{Some(PIN_PINNED)}
        else if attrs&0x100000!=0{Some(PIN_UNPINNED)}
        else{incoming}
    }
    type PinWindow=crate::transfer::FileWindow<std::path::PathBuf,PinAction>;
    fn collect(window:&mut PinWindow,stats:&mut PinReconcileStats)->Result<()>{
        let (path,result)=window.receive()?;
        match result{
            Ok(PinAction::Hydrate)=>stats.hydrated=stats.hydrated.saturating_add(1),
            Ok(PinAction::Dehydrate)=>stats.dehydrated=stats.dehydrated.saturating_add(1),
            Ok(_)=>{},
            Err(error)=>stats.note_error(format!("change availability {}: {error:#}",path.display())),
        }
        Ok(())
    }
    fn schedule(window:&mut PinWindow,stats:&mut PinReconcileStats,p:std::path::PathBuf,d:Details,
        inherited:Option<i32>,action:PinAction)->Result<()>{
        if !window.accepts(|path|path!=&p){collect(window,stats)?;}
        window.submit_local(p.clone(),move||{
            validate_identity(&d.identity)?;
            let Some(current)=details(&p)? else{return Ok(PinAction::None)};
            // Pin state, version or local edits may have changed in the queue.
            if current.identity!=d.identity || current.pin!=d.pin ||
                pin_action(current.pin,current.state,current.size,current.on_disk,inherited)!=action{
                return Ok(PinAction::None);
            }
            match action{
                PinAction::Hydrate=>keep_local(&p)?,
                PinAction::Dehydrate=>{
                    if cache_progress::release(&p,&current.identity)?!=0{return Ok(PinAction::None);}
                }
                _=>return Ok(PinAction::None),
            }
            Ok(action)
        })
    }
    fn walk(dir:&Path,incoming:Option<i32>,stats:&mut PinReconcileStats,window:&mut PinWindow){
        let entries=match std::fs::read_dir(dir){
            Ok(entries)=>entries,
            Err(error)=>{stats.note_error(format!("list {}: {error}",dir.display()));return;}
        };
        for entry in entries{
            let entry=match entry{Ok(entry)=>entry,Err(error)=>{stats.note_error(format!("list {}: {error}",dir.display()));continue;}};
            let p=entry.path();
            let name=entry.file_name();
            if name.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){continue;}
            let m=match std::fs::symlink_metadata(&p){Ok(m)=>m,Err(error)=>{stats.note_error(format!("stat {}: {error}",p.display()));continue;}};
            if m.file_type().is_symlink(){continue;}
            if m.is_dir(){
                let inherited=dir_intent(m.file_attributes(),incoming);
                let next=if is_placeholder(&p){
                    match details(&p){
                        Ok(Some(d))=>match d.pin{
                            PIN_PINNED=>Some(PIN_PINNED),
                            PIN_UNPINNED|PIN_EXCLUDED=>Some(d.pin),
                            _=>inherited,
                        },
                        Ok(None)=>inherited,
                        Err(error)=>{stats.note_error(format!("query directory {}: {error:#}",p.display()));inherited}
                    }
                }else{inherited};
                walk(&p,next,stats,window);
                continue;
            }
            if !is_placeholder(&p){continue;}
            let d=match details(&p){
                Ok(Some(d))=>d,
                Ok(None)=>continue,
                Err(error)=>{stats.note_error(format!("query {}: {error:#}",p.display()));continue;}
            };
            stats.examined=stats.examined.saturating_add(1);
            if d.identity==EXCLUDED_ID||d.pin==PIN_EXCLUDED{stats.skipped_excluded=stats.skipped_excluded.saturating_add(1);continue;}
            if let Some(hash)=parse_resident_hash(&d.identity){
                // Migrate legacy v1 auto-pinned resident placeholders once to v2
                // + PIN_UNSPECIFIED. Preserve explicit user pins on v2 files, and
                // reset any unpinned intent back to PIN_UNSPECIFIED (never dehydrate).
                if d.identity.starts_with(RESIDENT_SYNCED_PREFIX_V1)&&d.state==1&&d.on_disk==d.size{
                    if let Ok(new_v2)=resident_synced_identity(hash){
                        let _=unsafe{cs_migrate_resident_v1(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,new_v2.as_ptr(),new_v2.len() as u32)};
                    }
                }else if d.pin==PIN_UNPINNED{
                    let _=unsafe{cs_repin_resident(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32)};
                }
                continue;
            }
            match pin_action(d.pin,d.state,d.size,d.on_disk,incoming){
                PinAction::None=>{}
                PinAction::SkipDirty=>stats.skipped_dirty=stats.skipped_dirty.saturating_add(1),
                PinAction::SkipNotSynced=>stats.skipped_not_synced=stats.skipped_not_synced.saturating_add(1),
                PinAction::SkipExcluded=>stats.skipped_excluded=stats.skipped_excluded.saturating_add(1),
                action @ (PinAction::Hydrate|PinAction::Dehydrate)=>{
                    if let Err(error)=schedule(window,stats,p,d,incoming,action){stats.note_error(format!("availability worker: {error:#}"));}
                }
            }
        }
    }
    let root_meta=std::fs::symlink_metadata(root)?;
    if !root_meta.is_dir(){anyhow::bail!("Cloud Filter sync root is not a directory: {}",root.display());}
    let inherited=dir_intent(root_meta.file_attributes(),None);
    let mut window=PinWindow::new(crate::transfer::limits().files)?;
    walk(root,inherited,&mut stats,&mut window);
    while !window.is_idle(){collect(&mut window,&mut stats)?;}
    Ok(stats)
}
/// Pin a CloudSync file and make its complete data available locally.
pub fn keep_local(p:&Path)->Result<()>{
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("not a Cloud Filter file"))?;
    validate_identity(&d.identity)?;
    ensure!(async_io::change(p,&d.identity,async_io::CacheMode::Pin)?==0,"placeholder changed");
    Ok(())
}

/// Action requested from the Explorer CloudSync submenu hydration section.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ShellHydrationAction{
    FreeSpace,
    DownloadToDevice,
    AlwaysKeep,
}

#[derive(Clone,Debug,Default,Serialize)]
pub struct ShellHydrationReport{
    pub ok:bool,
    pub succeeded:u32,
    pub already_ok:u32,
    pub skipped_resident:u32,
    pub skipped_dirty:u32,
    pub skipped_excluded:u32,
    pub skipped_not_placeholder:u32,
    pub failed:u32,
    pub first_error:Option<String>,
}
impl ShellHydrationReport{
    fn note_error(&mut self,err:String){
        self.failed=self.failed.saturating_add(1);
        if self.first_error.is_none(){self.first_error=Some(err);}
    }
}

/// Apply `FreeSpace`, `DownloadToDevice`, or `AlwaysKeep` across one or more
/// files/folders using bounded async CFAPI/IOCP operations across all CFAPI drivers.
pub fn apply_shell_hydration_batch(paths:&[std::path::PathBuf],action:ShellHydrationAction)->ShellHydrationReport{
    let mut report=ShellHydrationReport::default();
    if let Err(e)=expose_placeholders(){
        report.note_error(format!("{e:#}"));
        return report;
    }
    type HydrationWindow=crate::transfer::FileWindow<std::path::PathBuf,bool>;
    let collect=|window:&mut HydrationWindow,report:&mut ShellHydrationReport|{
        match window.receive(){
            Ok((_,Ok(true)))=>report.succeeded=report.succeeded.saturating_add(1),
            Ok((_,Ok(false)))=>report.already_ok=report.already_ok.saturating_add(1),
            Ok((p,Err(e)))=>report.note_error(format!("{}: {e:#}",p.display())),
            Err(e)=>report.note_error(format!("{e:#}")),
        }
    };
    let mut window=match HydrationWindow::new(crate::transfer::limits().files){
        Ok(w)=>w,
        Err(e)=>{
            report.note_error(format!("{e:#}"));
            return report;
        }
    };
    let mut seen=std::collections::HashSet::<std::path::PathBuf>::new();
    let mut stack:Vec<std::path::PathBuf>=paths.to_vec();
    while let Some(p)=stack.pop(){
        let key=std::fs::canonicalize(&p).unwrap_or_else(|_|p.clone());
        if !seen.insert(key){continue;}
        let meta=match std::fs::symlink_metadata(&p){
            Ok(m)=>m,
            Err(e)=>{report.note_error(format!("{}: {e}",p.display()));continue;}
        };
        if meta.file_type().is_symlink(){continue;}
        if meta.is_dir(){
            if p.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK)){continue;}
            if is_placeholder(&p){
                if let Ok(Some(d))=details(&p){
                    if d.identity!=EXCLUDED_ID&&d.pin!=PIN_EXCLUDED{
                        match action{
                            ShellHydrationAction::AlwaysKeep=>{
                                if d.pin!=PIN_PINNED{
                                    let _=unsafe{cs_set_pin_state_exact(wide(&p).as_ptr(),std::ptr::null(),0,PIN_PINNED)};
                                }
                            }
                            ShellHydrationAction::FreeSpace=>{
                                if d.pin==PIN_PINNED{
                                    let _=unsafe{cs_set_pin_state_exact(wide(&p).as_ptr(),std::ptr::null(),0,PIN_UNSPECIFIED)};
                                }
                            }
                            ShellHydrationAction::DownloadToDevice=>{}
                        }
                    }
                }
            }
            if let Ok(entries)=std::fs::read_dir(&p){
                for entry in entries.flatten(){
                    let name=entry.file_name();
                    if name.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){continue;}
                    stack.push(entry.path());
                }
            }
            continue;
        }
        if !is_placeholder(&p){
            report.skipped_not_placeholder=report.skipped_not_placeholder.saturating_add(1);
            continue;
        }
        let d=match details(&p){
            Ok(Some(d))=>d,
            Ok(None)=>{report.skipped_not_placeholder=report.skipped_not_placeholder.saturating_add(1);continue;}
            Err(e)=>{report.note_error(format!("{}: {e:#}",p.display()));continue;}
        };
        if let Err(e)=validate_identity(&d.identity){
            report.note_error(format!("{}: {e:#}",p.display()));
            continue;
        }
        if d.identity==EXCLUDED_ID||d.pin==PIN_EXCLUDED{
            report.skipped_excluded=report.skipped_excluded.saturating_add(1);
            continue;
        }
        let is_resident=parse_resident_hash(&d.identity).is_some();
        match action{
            ShellHydrationAction::FreeSpace=>{
                if is_resident{
                    report.skipped_resident=report.skipped_resident.saturating_add(1);
                    continue;
                }
                if d.state!=1{
                    report.skipped_dirty=report.skipped_dirty.saturating_add(1);
                    continue;
                }
                if d.size==0||d.on_disk==0{
                    if d.pin==PIN_PINNED{
                        let _=unsafe{cs_set_pin_state_exact(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,PIN_UNSPECIFIED)};
                    }
                    report.already_ok=report.already_ok.saturating_add(1);
                    continue;
                }
                while !window.accepts(|existing|existing!=&p){collect(&mut window,&mut report);}
                let id=d.identity.clone();
                let path_job=p.clone();
                if let Err(e)=window.submit_local(p.clone(),move||{
                    let code=hr(unsafe{cs_set_pin_state_exact(wide(&path_job).as_ptr(),id.as_ptr(),id.len() as u32,PIN_UNPINNED)})?;
                    if code!=0{return Ok(false);}
                    let rel=cache_progress::release(&path_job,&id)?;
                    Ok(rel==0)
                }){
                    report.note_error(format!("{}: {e:#}",p.display()));
                }
            }
            ShellHydrationAction::DownloadToDevice=>{
                if d.pin==PIN_UNPINNED{
                    let _=unsafe{cs_set_pin_state_exact(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,PIN_UNSPECIFIED)};
                }
                if is_resident||d.size==0||d.on_disk>=d.size{
                    report.already_ok=report.already_ok.saturating_add(1);
                    continue;
                }
                while !window.accepts(|existing|existing!=&p){collect(&mut window,&mut report);}
                let id=d.identity.clone();
                let path_job=p.clone();
                if let Err(e)=window.submit_local(p.clone(),move||{
                    let st=async_io::change(&path_job,&id,async_io::CacheMode::Hydrate)?;
                    Ok(st==0)
                }){
                    report.note_error(format!("{}: {e:#}",p.display()));
                }
            }
            ShellHydrationAction::AlwaysKeep=>{
                if is_resident{
                    if d.pin==PIN_PINNED{
                        report.already_ok=report.already_ok.saturating_add(1);
                    }else{
                        match hr(unsafe{cs_set_pin_state_exact(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,PIN_PINNED)}){
                            Ok(0)=>report.succeeded=report.succeeded.saturating_add(1),
                            Ok(_)=>report.already_ok=report.already_ok.saturating_add(1),
                            Err(e)=>report.note_error(format!("{}: {e:#}",p.display())),
                        }
                    }
                    continue;
                }
                if d.pin==PIN_PINNED&&(d.size==0||d.on_disk>=d.size){
                    report.already_ok=report.already_ok.saturating_add(1);
                    continue;
                }
                while !window.accepts(|existing|existing!=&p){collect(&mut window,&mut report);}
                let id=d.identity.clone();
                let path_job=p.clone();
                if let Err(e)=window.submit_local(p.clone(),move||{
                    let st=async_io::change(&path_job,&id,async_io::CacheMode::Pin)?;
                    Ok(st==0)
                }){
                    report.note_error(format!("{}: {e:#}",p.display()));
                }
            }
        }
    }
    while !window.is_idle(){collect(&mut window,&mut report);}
    report.ok=report.failed==0;
    report
}
#[derive(Serialize,Deserialize)]
struct ResticIdentity{provider:String,reference:crate::restic::Reference}
fn restic_identity(r:&crate::restic::Reference)->Result<Vec<u8>>{
    r.validate()?;
    let b=serde_json::to_vec(&ResticIdentity{provider:"CloudSync.Restic".into(),reference:r.clone()})?;
    ensure!(b.len()<=4096,"repository placeholder identity exceeds 4096 bytes");Ok(b)
}
fn parse_restic(b:&[u8])->Result<crate::restic::Reference>{
    let i:ResticIdentity=serde_json::from_slice(b)?;
    ensure!(i.provider=="CloudSync.Restic","foreign repository placeholder");i.reference.validate()?;Ok(i.reference)
}
fn wps_identity(i:&WpsIdentity)->Result<Vec<u8>>{
    i.validate()?;
    let b=serde_json::to_vec(i)?;
    ensure!(b.len()<=4096,"WPS placeholder identity exceeds 4096 bytes");Ok(b)
}
fn parse_wps(b:&[u8])->Result<WpsIdentity>{WpsIdentity::parsed(b)}
fn validate_identity(b:&[u8])->Result<()>{
    if b==EXCLUDED_ID{return Ok(())}
    if parse_resident_hash(b).is_some(){return Ok(())}
    if parse(b).is_ok(){return Ok(())}
    if parse_restic(b).is_ok(){return Ok(())}
    parse_wps(b).map(|_|())
}
pub fn restic_placeholder(p:&Path)->Result<Option<super::ResticInfo>>{
    if !is_placeholder(p){return Ok(None)}
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
    if d.identity==EXCLUDED_ID || parse_resident_hash(&d.identity).is_some() || (directory_marker(&d.identity)&&p.is_dir()){return Ok(None)}
    let reference=parse_restic(&d.identity)?;
    let clean=d.pin!=3&&d.state==1&&d.size==reference.size;
    Ok(Some(super::ResticInfo{reference,clean,pinned:d.pin,on_disk:d.on_disk}))
}
pub fn excluded_placeholder(p:&Path)->Result<bool>{
    Ok(details(p)?.is_some_and(|d|d.identity==EXCLUDED_ID&&d.pin==3))
}
fn parse(b:&[u8])->Result<Identity>{let id:Identity=serde_json::from_slice(b)?;ensure!(id.provider=="CloudSync.Native"&&valid_path(&id.path)&&id.entry.kind=="file"&&id.entry.valid(),"invalid placeholder identity");Ok(id)}
// A standard-library Windows open can supply a long-path representation
// without canonicalizing through the target. Only ordinary normalized absolute
// drive/UNC paths are eligible; no new handling of device/relative paths.
fn ordinary_long_file_id_path(p:&Path)->bool{
    use std::path::{Component,Prefix};
    if !p.is_absolute(){return false}
    let Some(raw)=p.to_str() else{return false};
    fn ordinary_component(s:&str)->bool{
        if s.is_empty()||s=="."||s==".."||s.ends_with(['.',' '])||
            s.chars().any(|c|c.is_control()||matches!(c,'\0'|':'|'?'|'*'|'<'|'>'|'|'|'"')){return false}
        let stem=s.split('.').next().unwrap_or("").trim_end_matches(['.',' ']).to_ascii_uppercase();
        if matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$"|"CLOCK$"){return false}
        if let Some(n)=stem.strip_prefix("COM").or_else(||stem.strip_prefix("LPT")){
            if matches!(n,"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³"){return false}
        }
        true
    }
    let normalized=raw.replace('/',"\\");
    match p.components().next(){
        Some(Component::Prefix(prefix))=>match prefix.kind(){
            Prefix::Disk(d) if d.is_ascii_alphabetic()=>{
                normalized.as_bytes().get(2)==Some(&b'\\')&&normalized[3..].split('\\').all(ordinary_component)
            },
            Prefix::UNC(_,_)=>{
                normalized.starts_with("\\\\")&&normalized[2..].split('\\').count()>=3&&normalized[2..].split('\\').all(ordinary_component)
            },
            _=>false,
        },
        _=>false,
    }
}
fn ordinary_long_file_id(p:&Path)->Result<String>{
    use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_BACKUP_SEMANTICS};
    // Exactly the native cs_file_id open semantics: attributes-only,
    // OPEN_EXISTING, same share flags, and examine the reparse point itself.
    // std::fs::OpenOptions handles ordinary Windows extended-length syntax.
    let mut opts=std::fs::OpenOptions::new();
    opts.access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS);
    let file=opts.open(p).context("open ordinary long path for file identity")?;
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    if unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}==0{return Err(std::io::Error::last_os_error().into())}
    Ok(format!("{:x}:{:x}",info.dwVolumeSerialNumber,((info.nFileIndexHigh as u64)<<32)|info.nFileIndexLow as u64))
}
#[cfg(test)]
fn mark_synced_directory(path:&Path,key:&str)->Result<()>{
    DirectoryFeedback::default().settle("test",path,key)
}
fn conflict_fid(s:&str)->Result<(u64,u64)>{let (v,f)=s.split_once(':').context("missing conflict physical identity")?;let x=(u64::from_str_radix(v,16)?,u64::from_str_radix(f,16)?);ensure!(x.0!=0&&x.1!=0,"zero conflict physical identity");Ok(x)}
pub fn file_id(p:&Path)->Result<String>{
    let w=wide(p);let mut v=0;let mut i=0;let result=unsafe{cs_file_id(w.as_ptr(),&mut v,&mut i)};
    if result>=0{return Ok(format!("{v:x}:{i:x}"))}
    // Do not retry access denied, other native failures, or ambiguous paths.
    // 260 includes the legacy terminating NUL; preserve all existing short
    // path and already-verbatim native behavior.
    if w.len()>260&&matches!(result as u32,0x80070003|0x800700CE)&&ordinary_long_file_id_path(p){
        return ordinary_long_file_id(p)
    }
    hr(result)?;unreachable!("negative HRESULT returned success")
}
#[cfg(test)]
mod ordinary_long_file_id_tests{
    use super::*;
    #[test]
    fn ordinary_long_path_identity_matches_verbatim_without_cf(){
        let fixture=tempfile::tempdir().unwrap();let mut path=fixture.path().to_owned();
        while path.as_os_str().encode_wide().count()<275{
            path.push("ordinary-long-path-abcdefghijk");std::fs::create_dir(&path).unwrap();
        }
        let path=path.join("file.txt");std::fs::write(&path,b"ordinary long file identity fixture").unwrap();
        assert!(ordinary_long_file_id_path(&path),"fixture must be a plain absolute drive/UNC path");
        let m=std::fs::symlink_metadata(&path).unwrap();assert!(m.is_file()&&!m.file_type().is_symlink());
        let canonical=path.canonicalize().unwrap();let native_verbatim=file_id(&canonical).unwrap();
        assert_eq!(file_id(&path).unwrap(),native_verbatim);
        assert_eq!(ordinary_long_file_id(&path).unwrap(),native_verbatim);
        assert_eq!(std::fs::read(&path).unwrap(),b"ordinary long file identity fixture");
    }
    #[test]
    fn long_file_id_conversion_rejects_relative_device_and_ambiguous_paths(){
        for raw in [r"relative\file",r"C:relative\file",r"\\.\C:\file",r"\\?\GLOBALROOT\Device\HarddiskVolume1\file",r"C:\folder\..\file",r"C:\folder\.\file",r"C:\folder\NUL.txt",r"C:\folder\COM¹.txt",r"C:\folder\file.",r"C:\folder\file:stream",r"C:\folder\\file"]{
            assert!(!ordinary_long_file_id_path(Path::new(raw)),"fallback accepted {raw}");
        }
        assert!(ordinary_long_file_id_path(Path::new(r"C:\folder\ordinary.txt")));
        assert!(ordinary_long_file_id_path(Path::new(r"\\server\share\folder\ordinary.txt")));
    }
}
pub fn is_placeholder(p:&Path)->bool{unsafe{cs_is_cloud(wide(p).as_ptr())==1}}
pub fn placeholder(p:&Path)->Result<Option<Entry>>{placeholder_at(p,"")}
/// Parse a WPS placeholder identity regardless of its sync state. Used only to
/// decide whether a local upload source was a Cloud Filter placeholder; clean
/// placeholders are recognized through `wps_placeholder_at`.
pub fn wps_identity_at(p:&Path)->Result<Option<WpsIdentity>>{
    if !is_placeholder(p){return Ok(None);}
    let Some(d)=details(p)? else{return Ok(None);};
    if d.pin==3||d.identity==EXCLUDED_ID||parse_resident_hash(&d.identity).is_some()||(directory_marker(&d.identity)&&p.is_dir()){return Ok(None);}
    Ok(match parse_wps(&d.identity){Ok(id)=>Some(id),Err(_)=>None})
}
/// Return the WPS identity of a clean placeholder. Dirty placeholders (including
/// partial local edits) return `None` so normal hashing sees the actual bytes.
/// The same namespace-only exception as native placeholders applies: a rename
/// can clear the in-sync bit without touching data, so a same-length state 2
/// placeholder at a different name still represents its unchanged remote version.
pub fn wps_placeholder_at(p:&Path,name:&str)->Result<Option<WpsIdentity>>{
    if !is_placeholder(p){return Ok(None);}
    let Some(d)=details(p)? else{return Ok(None);};
    if d.pin==3||d.identity==EXCLUDED_ID||parse_resident_hash(&d.identity).is_some()||(directory_marker(&d.identity)&&p.is_dir()){return Ok(None);}
    let Ok(id)=parse_wps(&d.identity) else{return Ok(None);};
    let clean=d.size==id.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path);
    Ok(clean.then_some(id))
}
pub fn placeholder_at(p:&Path,name:&str)->Result<Option<Entry>>{
    if !is_placeholder(p){return Ok(None);}
    if let Some(d)=details(p)?{
        if d.pin==3||d.identity==EXCLUDED_ID||parse_resident_hash(&d.identity).is_some()||(directory_marker(&d.identity)&&p.is_dir()){return Ok(None);}
        if let Ok(id)=parse(&d.identity){
            // Renaming may clear the in-sync bit without changing any data.
            // Only reuse that identity for a namespace change of the same length.
            if d.size==id.entry.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path){
                return Ok(Some(id.entry));
            }
            return Ok(None);
        }
        if let Ok(id)=parse_wps(&d.identity){
            if d.size==id.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path){
                return Ok(Some(id.entry()));
            }
            return Ok(None);
        }
        // Repository placeholders are owned by the Restic workspace, which
        // validates their reference separately. Treat them as ordinary files
        // here so a generic content scan hashes real (hydrated) data.
        if parse_restic(&d.identity).is_ok(){return Ok(None);}
        return Err(anyhow::anyhow!("invalid placeholder identity"));
    }
    Ok(None)
}
struct Network{root:std::path::PathBuf,endpoint:String,token:String,http:Client}
// Traversal-only paths are structural ancestors, not candidates for the
// file-availability actions. Keep the legacy Include/Exclude behavior.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct ProviderScanDisposition{
    apply_exclusion:Option<bool>,
    check_known_descendants:bool,
}
fn provider_scan_disposition(scope:crate::allow_roots::Scope,is_directory:bool)->ProviderScanDisposition{
    use crate::allow_roots::Scope;
    match scope{
        Scope::Include=>ProviderScanDisposition{apply_exclusion:Some(false),check_known_descendants:false},
        Scope::Exclude=>ProviderScanDisposition{apply_exclusion:Some(true),check_known_descendants:is_directory},
        Scope::TraverseOnly=>ProviderScanDisposition{apply_exclusion:None,check_known_descendants:false},
    }
}
#[cfg(test)]
#[test]
fn provider_scan_disposition_preserves_legacy_and_traversal_only_structure(){
    use crate::allow_roots::Scope;
    for is_directory in [false,true]{
        let check=|scope,action,check_known|{
            let disposition=provider_scan_disposition(scope,is_directory);
            assert_eq!(disposition.apply_exclusion,action);
            assert_eq!(disposition.check_known_descendants,check_known);
        };
        check(Scope::Include,Some(false),false);
        check(Scope::Exclude,Some(true),is_directory);
        check(Scope::TraverseOnly,None,false);
    }
}
fn machine_context()->Result<Option<(std::path::PathBuf,String)>>{
    use std::os::windows::ffi::OsStringExt;
    let mut base=vec![0u16;32768];let mut sid=vec![0u16;512];
    let result=hr(unsafe{cs_machine_witness_context(base.as_mut_ptr(),base.len() as u32,sid.as_mut_ptr(),sid.len() as u32)})?;
    if result==1{return Ok(None)}
    ensure!(result==0,"unqualified machine registration context");
    let n=base.iter().position(|c|*c==0).context("invalid machine base")?;
    let m=sid.iter().position(|c|*c==0).context("invalid machine user")?;
    ensure!(n>0&&m>0,"invalid machine registration context");
    Ok(Some((std::path::PathBuf::from(std::ffi::OsString::from_wide(&base[..n])),String::from_utf16(&sid[..m])?)))
}
fn valid_machine_generation(generation:&str)->bool{
    generation.len()==64&&generation.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
fn machine_removal_census_context(expected_generation:&str)->Result<std::path::PathBuf>{
    use std::os::windows::ffi::OsStringExt;
    ensure!(valid_machine_generation(expected_generation),"invalid machine removal generation");
    let expected:Vec<u16>=expected_generation.encode_utf16().chain(Some(0)).collect();
    let mut base=vec![0u16;32768];
    let result=hr(unsafe{cs_machine_removal_census_context(expected.as_ptr(),base.as_mut_ptr(),base.len() as u32)})?;
    ensure!(result==0,"unqualified closed-intent machine removal census context");
    let n=base.iter().position(|c|*c==0).context("invalid machine base")?;
    ensure!(n>0,"invalid machine base");
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(&base[..n])))
}
fn machine_uninstall_census_at(base:&Path)->Result<serde_json::Value>{
    let mut pending_owner_directories=0u32;let mut count=0usize;
    for entry in std::fs::read_dir(base)?{
        let entry=entry?;count+=1;ensure!(count<=4096,"machine witness census exceeds bound");
        let name=entry.file_name();
        if name=="admission.lock"{continue}
        let sid=name.to_str().context("unknown machine witness entry")?;
        ensure!(sid.starts_with("S-")&&sid.len()<=184&&sid.bytes().all(|b|b.is_ascii_digit()||b==b'S'||b==b'-'),"unknown machine witness entry");
        let sid:Vec<u16>=sid.encode_utf16().chain(Some(0)).collect();
        ensure!(hr(unsafe{cs_machine_owner_dir_qualified(wide(&entry.path()).as_ptr(),sid.as_ptr())})?==0,"unknown machine witness owner");
        // Presence only; never read another user's marker contents, profile,
        // root path, credential or actual workspace data.
        if std::fs::read_dir(entry.path())?.next().transpose()?.is_some(){pending_owner_directories+=1;}
    }
    let mut shell=0u32;
    ensure!(hr(unsafe{cs_machine_shell_registration_count(&mut shell)})?==0,"machine Shell census unavailable");
    let idle=hr(unsafe{cs_machine_uninstall_idle()})?==0;
    let clear=pending_owner_directories==0&&shell==0&&idle;
    Ok(serde_json::json!({"schema":1,"status":if clear{"clear"}else{"hold"},
        "pending_owner_directories":pending_owner_directories,"shell_registrations":shell,"known_processes_idle":idle}))
}
/// Read-only machine census. Installer must already hold the exact installed
/// admission.lock exclusively through the entire uninstall. This command
/// alone does not acquire or attest that external lifetime fence.
pub fn machine_uninstall_census()->Result<serde_json::Value>{
    let Some((base,_))=machine_context()?else{anyhow::bail!("machine installation unavailable")};
    machine_uninstall_census_at(&base)
}
/// Narrow read-only maintenance census for an explicitly persisted CLOSED_INTENT
/// removal of the exact same generation while the uninstaller holds the
/// exclusive admission lock.
pub fn machine_uninstall_census_closed_removal(expected_generation:&str)->Result<serde_json::Value>{
    let base=machine_removal_census_context(expected_generation)?;
    machine_uninstall_census_at(&base)
}
/// Machine binaries hold a shared admission lease across all normal CLI
/// execution. The uninstall census is the only exempt read-only command.
pub fn machine_runtime_admission()->Result<Option<std::fs::File>>{
    let Some((base,_))=machine_context()?else{return Ok(None)};
    Ok(Some(machine_witness::acquire_admission(&base)?))
}
pub(crate) fn finish_machine_terminal_if_plain(root:&Path)->Result<()>{
    finish_detach(root,begin_machine_terminal(root,false)?)
}
// Legacy installs have no witness, but need the same proof of absence.
fn finish_detach(root:&Path,witness:Option<MachineWitness>)->Result<()>{
    match witness{
        Some(witness)=>witness.finish_terminal(strict_machine_absence),
        None=>strict_machine_absence(root),
    }
}
// Exact diagnostic classification only. The native check may fail while
// opening, inspecting, or querying a directory; no failure proves absence.
#[derive(Debug)]
struct RetirementCfUnavailable;
impl std::fmt::Display for RetirementCfUnavailable{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("Cloud Filter HRESULT 0x80070001")
    }
}
impl std::error::Error for RetirementCfUnavailable{}
fn retirement_cf_result(raw:i32)->Result<i32>{
    if raw==0x80070001u32 as i32{return Err(RetirementCfUnavailable.into())}
    hr(raw)
}
/// Fixed CLI diagnostic predicate; not an authorization or removal result.
#[doc(hidden)]
pub fn retirement_cf_unavailable(error:&anyhow::Error)->bool{
    error.downcast_ref::<RetirementCfUnavailable>().is_some()
}
pub(crate) fn ensure_retirement_unregistered_root(root:&Path)->Result<()>{
    ensure!(retirement_cf_result(unsafe{cs_sync_root_definitely_absent(wide(root).as_ptr())})?==0
        &&!explorer_registered(root)?,"Cloud Filter or Explorer registration remains or is unknown");
    Ok(())
}
#[cfg(test)]
#[test]
fn retirement_cf_unavailable_is_typed_but_never_absence(){
    let e=retirement_cf_result(0x80070001u32 as i32).unwrap_err();
    assert!(retirement_cf_unavailable(&e));
    assert_eq!(e.to_string(),"Cloud Filter HRESULT 0x80070001");
    for raw in [0x80070005u32 as i32,0x8007016au32 as i32]{
        let e=retirement_cf_result(raw).unwrap_err();
        assert!(!retirement_cf_unavailable(&e));
    }
    assert_eq!(retirement_cf_result(0).unwrap(),0);
    assert_eq!(retirement_cf_result(1).unwrap(),1);
    assert!(!retirement_cf_unavailable(&anyhow::anyhow!("Cloud Filter HRESULT 0x80070001")));
}
// Fresh hosted volumes may not have a Cloud Filter instance until the
// first registration. Prove absence using the production predicate on a
// separate ordinary directory, never on behalf of a real workspace.
#[cfg(test)]
#[test]
#[ignore = "requires a disposable hosted Windows runner"]
fn hosted_retirement_cf_volume_lifecycle() -> Result<()> {
    ensure!(std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true")
        && std::env::var("RUNNER_ENVIRONMENT").as_deref()==Ok("github-hosted")
        && std::env::var("CS_RETIRE_CF_FIXTURE").as_deref()==Ok("1"),
        "requires hosted retirement fixture");
    use crate::managed_local_security as security;
    let volume=|id:&str|id.split_once(':').map(|(v,_)|v.to_owned()).context("missing hosted fixture volume");
    let qualify_volume=|ordinary_base:&Path,registration_base:&Path,tag:&str|->Result<String>{
        for p in [registration_base,ordinary_base]{
            security::local_ntfs(p)?;
            for ancestor in p.ancestors().filter(|a|a.has_root()){security::ordinary(ancestor,true)?;}
        }
        let reg_base_id=file_id(registration_base)?;
        let ord_base_id=file_id(ordinary_base)?;
        let vol=volume(&reg_base_id)?;
        ensure!(vol==volume(&ord_base_id)?,"retirement and registration fixture volumes differ");
        let mut ordinary=tempfile::Builder::new().prefix("cs-retire-proof-").tempdir_in(ordinary_base)?;
        ordinary.disable_cleanup(true);
        let proof=ordinary.path().join("ordinary");
        security::create_private(&proof)?;
        let mut fixture=tempfile::Builder::new().prefix("cs-retire-cf-").tempdir_in(registration_base)?;
        fixture.disable_cleanup(true);
        let root=fixture.path().join("root");
        security::create_private(&root)?;
        let ordinary_parent_id=file_id(ordinary.path())?;
        let fixture_parent_id=file_id(fixture.path())?;
        let proof_id=file_id(&proof)?;
        let root_id=file_id(&root)?;
        for id in [&ordinary_parent_id,&fixture_parent_id,&proof_id,&root_id]{
            ensure!(volume(id)?==vol,"fresh hosted fixture volume changed");
        }
        ensure!(root_id!=proof_id,"distinct fixture roots required");
        let verify_scope=||->Result<()>{
            ensure!(file_id(registration_base)?==reg_base_id&&file_id(ordinary_base)?==ord_base_id&&
                file_id(ordinary.path())?==ordinary_parent_id&&file_id(fixture.path())?==fixture_parent_id&&
                file_id(&proof)?==proof_id&&file_id(&root)?==root_id,"hosted fixture identity changed");
            Ok(())
        };
        verify_scope()?;
        for (p,label) in [(&proof,"ordinary"),(&root,"separate-registration-root")]{
            match ensure_retirement_unregistered_root(p) {
                Ok(())=>println!("Retirement CF initial {tag}/{label}: absent"),
                Err(e) if retirement_cf_unavailable(&e)=>println!("Retirement CF initial {tag}/{label}: unavailable 0x80070001"),
                Err(e)=>return Err(e),
            }
        }
        let mut provider=Provider::start(&root,"http://127.0.0.1:1".into(),"fixture".into())?;
        verify_scope()?;
        ensure!(owned_root(&root)?,"missing hosted CF registration");
        ensure!(ensure_retirement_unregistered_root(&root).is_err(),"registered root accepted as absent");
        provider.disconnect()?;
        drop(provider);
        verify_scope()?;
        ensure!(owned_root(&root)?,"hosted CF ownership changed before detach");
        unregister(&root)?;
        verify_scope()?;
        strict_machine_absence(&root)?;
        strict_machine_absence(&proof).context("ordinary retirement CF proof unavailable after detach")?;
        security::private_dir(&proof)?;
        security::private_dir(&root)?;
        ensure_plain_tree(ordinary.path())?;
        ensure_plain_tree(fixture.path())?;
        ordinary.disable_cleanup(false);
        fixture.disable_cleanup(false);
        Ok(vol)
    };
    let local=std::fs::canonicalize(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)?;
    let profile=std::fs::canonicalize(std::env::var_os("USERPROFILE").context("USERPROFILE")?)?;
    ensure!(local.starts_with(&profile)&&!path_has_appdata_component(&profile),
        "expected profile-local AppData and a separate sync root");
    let mut qualified=vec![qualify_volume(&local,&profile,"profile")?];
    for env_key in ["RUNNER_TEMP","GITHUB_WORKSPACE"]{
        if let Some(raw)=std::env::var_os(env_key){
            let candidate=std::fs::canonicalize(raw)?;
            if !path_has_appdata_component(&candidate){
                let cand_vol=volume(&file_id(&candidate)?)?;
                if !qualified.contains(&cand_vol){
                    qualified.push(qualify_volume(&candidate,&candidate,env_key)?);
                }
            }
        }
    }
    println!("RETIREMENT_CF_VOLUME_VERIFIED");
    Ok(())
}
fn strict_machine_absence(root:&Path)->Result<()>{
    ensure_retirement_unregistered_root(root)?;
    ensure_plain_tree(root)
}
// A cold CF volume may report INVALID_FUNCTION before first registration.
// This classification is only for a non-destructive connection attempt on a
// separately qualified, held ordinary directory. It is not retirement absence.
fn fresh_root_query_admits(raw:i32)->bool{
    // HRESULT_FROM_WIN32: INVALID_FUNCTION, NOT_A_CLOUD_FILE, CLOUD_FILE_NOT_UNDER_SYNC_ROOT.
    matches!(raw as u32,0x80070001|0x80070178|0x80070186)
}
fn admit_fresh_machine_root(root:&Path,held:&std::fs::File)->Result<()>{
    use std::os::windows::io::AsRawHandle;
    let mut raw=0;
    ensure!(hr(unsafe{cs_fresh_root_query(held.as_raw_handle() as *mut c_void,&mut raw)})
        .context("CF provider stage: held fresh-root metadata")?==0,"Fresh CF root is not an ordinary directory");
    ensure!(fresh_root_query_admits(raw),"Fresh CF root query not admitted HRESULT 0x{:08X}",raw as u32);
    ensure!(!explorer_registered(root).context("CF provider stage: fresh-root Shell query")?,"Existing Explorer registration");
    ensure_plain_tree(root)?;
    Ok(())
}
#[cfg(test)]
#[test]
fn fresh_machine_root_admission_is_not_retirement_absence(){
    for raw in [0x80070001u32,0x80070178,0x80070186]{assert!(fresh_root_query_admits(raw as i32));}
    for raw in [0u32,1,0x80070005,0x80070057,0x8007016a,0x80070176]{assert!(!fresh_root_query_admits(raw as i32));}
    let e=retirement_cf_result(0x80070001u32 as i32).context("CF provider stage: retirement").unwrap_err();
    assert!(retirement_cf_unavailable(&e));
    assert_eq!(e.root_cause().to_string(),"Cloud Filter HRESULT 0x80070001");
}
fn arm_machine_witness(root:&Path)->Result<(Option<MachineWitness>,bool)>{
    let Some((base,sid))=machine_context().context("CF provider stage: machine witness context")?else{return Ok((None,false))};
    let owned=owned_root(root).context("CF provider stage: initial owned-root query")?;
    if !owned{crate::managed_local_security::ordinary(root,true)?;}
    Ok((Some(MachineWitness::arm_adopting_verified_owned(&base,&sid,root,owned,admit_fresh_machine_root)
        .context("CF provider stage: arm machine witness")?),owned))
}
fn clear_failed_fresh_machine_witness(root:&Path,witness:Option<MachineWitness>,was_owned:bool){
    if !was_owned{
        if let Some(witness)=witness{
            if strict_machine_absence(root).is_ok(){
                let _=witness.finish_terminal(|_|Ok(()));
            }
        }
    }
}
fn begin_machine_terminal(root:&Path,registration_present:bool)->Result<Option<MachineWitness>>{
    let Some((base,sid))=machine_context()?else{return Ok(None)};
    let witness=if owned_root(root).unwrap_or(false){
        MachineWitness::terminal_begin_adopting_verified_owned(&base,&sid,root,registration_present)?
    }else{
        MachineWitness::terminal_begin(&base,&sid,root,registration_present)?
    };
    Ok(Some(witness))
}
// Shared worker-only maintenance, advisory events do not alter sync status.
pub(crate) fn provider_search_maintenance(ptr:*mut c_void){
    let mut value=-1;
    if unsafe{cs_provider_search_maintenance(ptr,&mut value)}!=0{return;}
    let status=match value{
        0=>"scope_included",1=>"deferred_service",2=>"service_disabled",3=>"service_missing",
        4=>"service_unavailable",5=>"not_content_indexed",6=>"scope_excluded",
        7=>"receipt_ambiguous",8=>"root_unqualified",9=>"query_unavailable",10=>"scope_missing_manual",_=>return,
    };
    crate::sync_protocol::emit_provider_notice("cloudsync","search-readiness-v1",&serde_json::json!({"state":status}));
}
pub(crate) fn provider_explorer_health(ptr:*mut c_void,force:bool){
    let mut outcome=-1i32;
    let mut detail_hr=0i32;
    if unsafe{cs_provider_explorer_health(ptr,i32::from(force),&mut outcome,&mut detail_hr)}!=0{return;}
    match outcome{
        0=>crate::sync_protocol::emit_provider_notice("cloudsync","shell-icons-health-v1",&serde_json::json!({"state":"healthy"})),
        1=>{
            eprintln!("CloudSync: automatically repaired Explorer sync root status icon registration (mask=0x{:x})",detail_hr as u32);
            crate::sync_protocol::emit_provider_notice("cloudsync","shell-icons-health-v1",&serde_json::json!({"state":"repaired","mask":detail_hr as u32}));
        }
        2=>crate::sync_protocol::emit_provider_notice("cloudsync","shell-icons-health-v1",&serde_json::json!({"state":"needs_elevated_repair","hresult":format!("0x{:08X}",detail_hr as u32)})),
        3=>crate::sync_protocol::emit_provider_notice("cloudsync","shell-icons-health-v1",&serde_json::json!({"state":"provider_disconnected","hresult":format!("0x{:08X}",detail_hr as u32)})),
        4=>crate::sync_protocol::emit_provider_notice("cloudsync","shell-icons-health-v1",&serde_json::json!({"state":"repair_failed","hresult":format!("0x{:08X}",detail_hr as u32)})),
        _=>{}
    }
}
pub struct Provider{ptr:*mut c_void,pub(crate) directories:DirectoryFeedback,startup_feedback:std::cell::Cell<bool>,_net:Option<Box<Network>>,_machine_witness:Option<MachineWitness>}
impl Provider{
    pub fn start(root:&Path,endpoint:String,token:String)->Result<Self>{
        Self::start_with_pause_hydration(root,endpoint,token,false)
    }
    pub fn start_with_pause_hydration(root:&Path,endpoint:String,token:String,reject_initial:bool)->Result<Self>{
        Self::start_with_options(root,endpoint,token,reject_initial,false)
    }
    pub fn start_with_options(root:&Path,endpoint:String,token:String,reject_initial:bool,joint_schema:bool)->Result<Self>{
        validate_cloud_volume(root).context("CF provider stage: native volume")?;
        expose_placeholders().context("CF provider stage: native expose placeholders")?;
        let mut net=Box::new(Network{root:root.to_path_buf(),endpoint,token,http:Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(45)).redirect(reqwest::redirect::Policy::none()).build()?});
        let mut ptr=std::ptr::null_mut();
        connection_checkpoint("owner");
        let (machine_witness,was_owned)=arm_machine_witness(root)?;
        connection_checkpoint("events");
        let cap=if joint_schema{2}else{0};
        if let Err(err)=hr(unsafe{cs_connect(wide(root).as_ptr(),read_range,async_io::submit,cache_progress::callback(),(&mut *net as *mut Network).cast(),i32::from(reject_initial),cap,native_checkpoint,&mut ptr)}).context("CF provider stage: native connect"){
            clear_failed_fresh_machine_witness(root,machine_witness,was_owned);
            return Err(err);
        }
        connection_checkpoint("ready");
                provider_search_maintenance(ptr);
        provider_explorer_health(ptr,true);
        let _=exclude_internal_work_dir(root);
        Ok(Self{ptr,directories:Default::default(),startup_feedback:std::cell::Cell::new(true),_net:Some(net),_machine_witness:machine_witness})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    pub(crate) fn maintain_search_index(&self){provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    /// Applies only to new Cloud Filter hydrate requests, never local resident bytes.
    pub fn set_pause_hydration_reject(&self,reject:bool)->Result<()>{
        hr(unsafe{cs_set_pause_hydration_reject(self.ptr,i32::from(reject))})?;Ok(())
    }
    pub fn service_policy(&self,w:&crate::model::Workspace,scan:&crate::observer::Scan,rules:&crate::exclusions::Rules,db:&crate::index::Index)->Result<()>{
        use crate::observer::Scan;
        use std::os::windows::fs::MetadataExt;
        use anyhow::Context;
        w.verify()?;
        let apply=|path:&Path|->Result<()>{
            let name=path.strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            if !valid_path(&name){return Ok(());}
            let m=match std::fs::symlink_metadata(path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
            if m.file_type().is_symlink(){return Ok(());}
            let attrs=m.file_attributes();
            let disposition=provider_scan_disposition(rules.scope(&name),m.is_dir());
            if rules.outside_selection(&name) {
                crate::exclusions::observed::outside(&name);
                if attrs&SPECIAL_ATTRS==0 || is_placeholder(path) {
                    if let Ok(id)=file_id(path){scope_feedback::show(&w.root,path,&id);}
                }
                return Ok(())
            }
            if attrs&SPECIAL_ATTRS==0 && disposition.apply_exclusion!=Some(true) {
                scope_feedback::clear_after_move(path);
            }
            let Some(exclude)=disposition.apply_exclusion else{return Ok(());};
            if !exclude&&attrs&(SPECIAL_ATTRS|0x80000|0x100000)==0{return Ok(());}
            let identity=if is_placeholder(path){
                let d=details(path)?.context("placeholder changed")?;
                let is_resident=parse_resident_hash(&d.identity).is_some();
                if d.identity!=EXCLUDED_ID && !is_resident && !(m.is_dir() && directory_marker(&d.identity)){
                    let id=parse(&d.identity)?;
                    if self.startup_feedback.get()&&!exclude&&d.pin!=PIN_EXCLUDED&&d.state==1&&id.path==name&&id.entry.size==d.size{
                        let remote=crate::clientdb::entry(&db.db,1,&name)?;
                        if remote.same(&id.entry)&&remote.object_id==id.entry.object_id{refresh_verified_item(path);}
                    }
                }
                if !exclude&&(d.pin==3||d.identity==EXCLUDED_ID)&&!m.is_dir()&&!is_resident{crate::clientdb::queue_remark(db,&name)?;}
                if !exclude&&d.pin==2&&!m.is_dir()&&d.identity!=EXCLUDED_ID&&!is_resident&&d.on_disk>0{crate::clientdb::queue_cache(db,&name)?;}
                if !exclude&&d.pin!=3&&d.identity!=EXCLUDED_ID&&d.pin!=1&&d.pin!=2{return Ok(());}
                if is_resident&&!exclude&&d.pin!=3{return Ok(());}
                d.identity
            }else{
                if !exclude||attrs&SPECIAL_ATTRS!=0{return Ok(());}
                Vec::new()
            };
            let result=async_io::apply_policy(path,&identity,i32::from(exclude))
                .with_context(||format!("apply file availability policy to {name}"));
            // A browser or editor may still hold an ordinary temporary file.
            // Its exclusion is enforced independently of the optional icon.
            if exclude&&identity.is_empty(){
                match result{
                    Ok(_)=>{
                        shell_feedback_status(path,crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Excluded));
                        return Ok(());
                    }
                    Err(e)=>{eprintln!("Excluded local item: {e:#}");return Ok(());}
                }
            }
            result?;
            publish_inclusion(path,exclude);
            Ok(())
        };
        let walk=|root:&Path,min_depth:usize|->Result<()>{
            let mut it=walkdir::WalkDir::new(root).min_depth(min_depth).into_iter();
            while let Some(item)=it.next(){
                let d=item?;
                if d.file_name().to_string_lossy().eq_ignore_ascii_case(crate::model::WORK){if d.file_type().is_dir(){it.skip_current_dir();}continue;}
                let name=d.path().strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
                let excluded_directory=provider_scan_disposition(rules.scope(&name),d.file_type().is_dir()).check_known_descendants;
                apply(d.path())?;
                if excluded_directory{
                    let lo=format!("{}/",name.to_lowercase());let hi=format!("{}0",name.to_lowercase());
                    let known:bool=db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM client_entries WHERE scope IN(0,2) AND cloudsync_fold(path)>=?1 AND cloudsync_fold(path)<?2)")?
                        .query_row(rusqlite::params![lo,hi],|r|r.get(0))?;
                    // An excluded directory that has never participated in
                    // synchronization does not require per-child conversion.
                    if !known{it.skip_current_dir();}
                }
            }Ok(())
        };
        match scan{
            Scan::Full(_)=>{walk(&w.root,1)?;self.startup_feedback.set(false);},
            Scan::Paths(paths)=>for (name,_) in paths{
                let p=w.path(name)?;
                if p.is_dir(){walk(&p,0)?;}else{apply(&p)?;}
            },
            Scan::Unchanged=>{}
        }
        Ok(())
    }
    // Process persistent user requests only after the server index has been reconciled.
    pub fn release_requests(&self,w:&crate::model::Workspace,db:&crate::index::Index,rules:&crate::exclusions::Rules)->Result<()>{
        use crate::clientdb as d;
        let mut after=String::new();
        loop{
            let paths=d::cache_page(db,&after)?;
            if paths.is_empty(){break;}
            for name in paths{
                after=name.clone();
                if rules.excludes(&name){d::finish_cache(db,&name)?;continue;}
                let p=w.path(&name)?;
                if !is_placeholder(&p){d::finish_cache(db,&name)?;continue;}
                let Some(local)=details(&p)? else{d::finish_cache(db,&name)?;continue;};
                if local.pin!=2||local.identity==EXCLUDED_ID||parse_resident_hash(&local.identity).is_some()||local.on_disk==0||(directory_marker(&local.identity)&&p.is_dir()){d::finish_cache(db,&name)?;continue;}
                let id=parse(&local.identity)?;
                let remote=d::entry(&db.db,1,&name)?;
                if local.state!=1||!remote.same(&id.entry)||remote.object_id!=id.entry.object_id{
                    // The last local copy may be newer than the server's restored history.
                    continue;
                }
                cache_progress::release(&p,&local.identity)?;
                d::finish_cache(db,&name)?;
            }
        }
        Ok(())
    }
    pub(crate) fn pinned_conflict_identity(&self,root:&Path,p:&str,old:&Entry)->Result<Option<Vec<u8>>>{
        let target=root.join(p);let Some(d)=details(&target)? else{return Ok(None)};
        if d.pin!=1{return Ok(None)}
        ensure!(parse(&d.identity)?.path==p&&d.state!=1&&d.size==old.size&&file_id(&target)?==old.file_key
            &&owned_root(root)?&&local_thumbnail_available(&target)?,"pinned conflict scope changed");
        Ok(Some(d.identity))
    }
    pub(crate) fn revert_pinned_conflict_exact(&self,root:&Path,p:&str,old:&Entry,root_id:&str,expected:&[u8])->Result<()> {
        ensure!(file_id(root)?==root_id&&owned_root(root)?&&self.pinned_conflict_identity(root,p,old)?.as_deref()==Some(expected),"pinned conflict proof changed");
        let (vol,fid)=conflict_fid(&old.file_key)?;let (rv,rf)=conflict_fid(root_id)?;ensure!(vol==rv,"pinned conflict volume changed");
        // Verify old bytes and revert using the same exclusive, no-recall
        // file handle; a concurrent same-FID edit cannot strip an old pin.
        use std::os::windows::{ffi::OsStringExt,fs::OpenOptionsExt,io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle,GetFinalPathNameByHandleW};
        let target=root.join(p);let canonical=target.canonicalize()?;
        let mut held=std::fs::OpenOptions::new().read(true).write(true).share_mode(0).custom_flags(0x00100000).open(&target)?;
        let mut m:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(held.as_raw_handle() as _,&mut m)}!=0&&m.nNumberOfLinks==1
            &&u64::from(m.dwVolumeSerialNumber)==vol&&((u64::from(m.nFileIndexHigh)<<32)|u64::from(m.nFileIndexLow))==fid
            &&((u64::from(m.nFileSizeHigh)<<32)|u64::from(m.nFileSizeLow))==old.size
            &&m.dwFileAttributes&(0x1000|0x40000|0x400000)==0,"held prior conflict identity/extent differs");
        let mut named=vec![0u16;32768];let count=unsafe{GetFinalPathNameByHandleW(held.as_raw_handle() as _,named.as_mut_ptr(),named.len() as u32,0)} as usize;
        ensure!(count>0&&count<named.len()&&std::ffi::OsString::from_wide(&named[..count]).as_os_str()==canonical.as_os_str(),"held prior conflict pathname differs");
        let mut digest=blake3::Hasher::new();let n=std::io::copy(&mut held,&mut digest)?;
        ensure!(n==old.size&&digest.finalize().to_hex().as_str()==old.hash,"held prior conflict bytes differ");
        ensure!(hr(unsafe{cs_revert_pinned_conflict_held(wide(&target).as_ptr(),held.as_raw_handle(),vol,fid,rf,expected.as_ptr(),expected.len() as u32,old.size)})?==0,"pinned conflict revert uncertain");
        drop(held);ensure!(file_id(&target)?==old.file_key,"pinned conflict file replaced");Ok(())
    }
    pub(crate) fn mark_and_pin_conflict_exact(&self,root:&Path,p:&str,e:&Entry,root_id:&str,item_id:&str)->Result<std::fs::File> {
        let target=root.join(p);let expected=identity(p,e)?;
        ensure!(owned_root(root)?&&file_id(root)?==root_id&&file_id(&target)?==item_id&&local_thumbnail_available(&target)?,"pinned conflict replacement scope changed");
        crate::model::verify_file(&target,e)?;
        let (vol,fid)=conflict_fid(item_id)?;let (rv,rf)=conflict_fid(root_id)?;ensure!(vol==rv,"pinned conflict replacement volume changed");
        if let Some(d)=details(&target)?{
            ensure!(d.identity==expected&&d.size==e.size&&d.state==1&&d.pin!=3,"pinned conflict replacement identity changed");
        }else{
            let m=std::fs::metadata(&target)?;let modified=m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64;
            ensure!(m.len()==e.size&&file_id(&target)?==item_id,"pinned conflict replacement changed");
            crate::model::verify_file(&target,e)?;
            ensure!(hr(unsafe{cs_mark_conflict_fresh_exact(wide(&target).as_ptr(),expected.as_ptr(),expected.len() as u32,e.size,modified,vol,fid)})?==0,"pinned conflict mark uncertain");
        }
        ensure!(hr(unsafe{cs_pin_conflict_exact(wide(&target).as_ptr(),vol,fid,rf,expected.as_ptr(),expected.len() as u32,e.size)})?==0,"pinned conflict pin uncertain");
        // Hold the exact resident replacement against writers and deletion
        // until the caller's durable history/pending settlement finishes.
        use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle};
        ensure!(local_thumbnail_available(&target)?,"pinned conflict readback nonresident");
        let mut held=std::fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00100000).open(&target)?;
        let check=|f:&std::fs::File|->Result<()> {
            let mut m:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
            ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut m)}!=0&&m.nNumberOfLinks==1
                &&m.dwFileAttributes&(0x1000|0x40000|0x400000)==0
                &&format!("{:x}:{:x}",m.dwVolumeSerialNumber,(u64::from(m.nFileIndexHigh)<<32)|u64::from(m.nFileIndexLow))==item_id
                &&((u64::from(m.nFileSizeHigh)<<32)|u64::from(m.nFileSizeLow))==e.size,"held pinned conflict identity/extent differs");
            let d=details(&target)?.context("pinned replacement absent")?;
            ensure!(file_id(root)?==root_id&&file_id(&target)?==item_id&&d.identity==expected&&d.pin==1&&d.state==1&&local_thumbnail_available(&target)?,"pinned conflict readback differs");Ok(())
        };
        check(&held)?;let mut digest=blake3::Hasher::new();let n=std::io::copy(&mut held,&mut digest)?;
        ensure!(n==e.size&&digest.finalize().to_hex().as_str()==e.hash,"held pinned conflict bytes differ");check(&held)?;
        Ok(held)
    }
    pub(crate) fn prepare_preserved_conflict(&self,root:&Path,p:&str,old:&Entry,reject_pinned:bool)->Result<bool>{
        let target=root.join(p);
        let Some(d)=details(&target)? else{return Ok(false)};
        ensure!(parse(&d.identity)?.path==p&&d.state!=1&&d.pin!=3&&d.size==old.size,
            "conflicting placeholder changed");
        let parse_key=|s:&str|->Result<(u64,u64)>{
            let (v,f)=s.split_once(':').context("missing conflict physical identity")?;
            Ok((u64::from_str_radix(v,16)?,u64::from_str_radix(f,16)?))
        };
        let (volume,file)=parse_key(&old.file_key)?;
        let (root_volume,root_file)=parse_key(&file_id(root)?)?;
        ensure!(volume==root_volume&&owned_root(root)?,"conflict root changed");
        ensure!(!reject_pinned||d.pin!=1,"pinned conflict requires durable repin admission");
        let hr_value=unsafe{if reject_pinned{cs_revert_unpinned_conflict_exact(wide(&target).as_ptr(),volume,file,root_file,d.identity.as_ptr(),d.identity.len() as u32,d.size)}else{cs_revert_conflict(wide(&target).as_ptr(),volume,file,root_file,d.identity.as_ptr(),d.identity.len() as u32,d.size)}};
        ensure!(hr(hr_value)?==0,"conflicting placeholder identity changed");
        ensure!(file_id(&target)?==old.file_key,"conflict file replaced");
        Ok(d.pin==1)
    }
    pub fn install(&self,root:&Path,p:&str,old:&Entry,e:&Entry)->Result<bool>{
        let target=root.join(p);
        if !old.exists()&&e.kind=="file"{
            let b=identity(p,e)?;
            hr(unsafe{cs_create(wide(target.parent().unwrap()).as_ptr(),wide(Path::new(target.file_name().unwrap())).as_ptr(),i64::try_from(e.size)?,b.as_ptr(),b.len() as u32)})?;
            return Ok(true);
        }
        if old.kind=="file"&&e.kind!="dir"&&is_placeholder(&target){
            if let Some((old_id,true))=query(&target)?{
                ensure!(parse(&old_id)?.entry.same(old),"placeholder changed");
                let b=if e.exists(){identity(p,e)?}else{Vec::new()};
                let r=async_io::finish_replace(&target,&b,unsafe{cs_replace(wide(&target).as_ptr(),old_id.as_ptr(),old_id.len() as u32,b.as_ptr(),b.len() as u32,i64::try_from(e.size)?,i32::from(!e.exists()))})?;
                return Ok(r==0);
            }
        }
        Ok(false)
    }
    pub fn mark(&self,root:&Path,p:&str,e:&Entry)->Result<()>{
        let target=root.join(p);let b=identity(p,e)?;
        if is_placeholder(&target){
            if let Some(d)=details(&target)?{
                if parse_resident_hash(&d.identity).is_none(){
                    let existing=parse(&d.identity)?;
                    if d.size==e.size&&existing.entry.same(e)&&d.state!=0{
                        if d.state==1&&d.identity==b{refresh_verified_item(&target);return Ok(());}
                        if d.state==1||existing.path!=p{
                            ensure!(hr(unsafe{cs_reidentify(wide(&target).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,b.as_ptr(),b.len() as u32,e.size)})?==0,"placeholder changed before identity update");
                            return Ok(());
                        }
                    }
                }
            }
        }
        // A file may have changed after its upload. Verify the bytes before
        // marking it in sync and validate the file identity under an exclusive handle.
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(&target)?;
            Ok((file_id(&target)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;crate::model::verify_file(&target,e)?;
        ensure!(before==stamp()?&&before.1==e.size,"local file changed before marking it in sync");
        let (volume,id)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid file identity"))?;
        hr(unsafe{cs_mark(wide(&target).as_ptr(),b.as_ptr(),b.len() as u32,e.size,before.2,u64::from_str_radix(volume,16)?,u64::from_str_radix(id,16)?)})?;Ok(())
    }
}
impl Provider{
    pub fn disconnect(&mut self)->Result<()>{self.disconnect_inner(false)}
    fn disconnect_inner(&mut self,terminal:bool)->Result<()>{
        hr(unsafe{cs_disconnect(self.ptr,i32::from(terminal))})?;
        self.ptr=std::ptr::null_mut();self._machine_witness.take();Ok(())
    }
}
impl Drop for Provider{
    fn drop(&mut self){
        if let Err(e)=self.disconnect_inner(true){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            if let Some(witness)=self._machine_witness.take(){let _=Box::leak(Box::new(witness));}
            // The operating system may still invoke callbacks after a failed
            // disconnect. Keep their context valid until process termination.
            if let Some(net)=self._net.take(){let _=Box::leak(net);}
        }
    }
}
pub fn unregister(root:&Path)->Result<()>{
    let witness=begin_machine_terminal(root,true)?;
    hr(unsafe{cs_unregister(wide(root).as_ptr())})?;
    finish_detach(root,witness)
}
pub fn owned_root(root:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_root_owned(wide(root).as_ptr())})?==0)
}
// A detach first pins and hydrates all files while callbacks are available.
// It then disconnects the provider and reverts the fully local placeholders.
pub fn hydrate_tree(root:&Path)->Result<()>{walk_cloud_tree(root,true,false)}
pub fn revert_tree(root:&Path,allow_hydration:bool)->Result<()>{walk_cloud_tree(root,allow_hydration,true)}
// No downloads, pin changes, or placeholder conversions during preflight.
pub(crate) fn check_local_revert_tree(root:&Path)->Result<()>{
    walk_cloud_tree(root,false,false)
}
fn walk_cloud_tree(root:&Path,hydrate:bool,revert:bool)->Result<()>{
    use anyhow::Context;
    use std::os::windows::fs::MetadataExt;
    expose_placeholders()?;
    ensure!(owned_root(root)?,"not a CloudSync sync root");
    fn walk(dir:&Path,hydrate:bool,revert:bool)->Result<()>{
        for entry in std::fs::read_dir(dir)?{
            let entry=entry?;let p=entry.path();
            let m=std::fs::symlink_metadata(&p)?;
            let special=m.file_attributes()&SPECIAL_ATTRS!=0;
            let cloud=special&&is_placeholder(&p);
            if special&&!cloud {
                anyhow::bail!("unsupported reparse point: {}",p.display());
            }
            if m.is_dir(){
                ensure!(!cloud||!owned_root(&p)?,"nested sync root: {}",p.display());
                walk(&p,hydrate,revert)?;
            }
            if cloud{
                let mut check_local = !hydrate && !revert;
                if !m.is_dir() {
                    let item = details(&p)?.context("placeholder disappeared")?;
                    validate_identity(&item.identity).context("foreign placeholder identity")?;
                    if hydrate && (item.pin == 3 || item.identity == EXCLUDED_ID || parse_resident_hash(&item.identity).is_some()) {
                        // Exclusion and resident-synced placeholders are local-only.
                        // Require complete local data and exclusive access instead.
                        // cs_revert rechecks before conversion.
                        check_local = true;
                    } else if hydrate {
                        let status = async_io::change(&p, &item.identity, async_io::CacheMode::Pin)
                            .with_context(|| format!("hydrate {}", p.display()))?;
                        ensure!(status == 0, "placeholder changed before hydration: {}", p.display());
                    }
                }
                if check_local {
                    let status=hr(unsafe{cs_check_local_revert(wide(&p).as_ptr())})
                        .with_context(||format!("cannot revert locally: {}. Download all files, close open files and check write access before uninstalling",p.display()))?;
                    ensure!(status==0,"placeholder changed during preflight: {}",p.display());
                }
                if revert{
                    let status = hr(unsafe{cs_revert(wide(&p).as_ptr(),0)})
                        .with_context(||format!("could not keep {} locally; keep CloudSync installed and reconnect to the server",p.display()))?;
                    ensure!(status == 0, "placeholder changed before local conversion: {}", p.display());
                }
            }
        }
        Ok(())
    }
    walk(root,hydrate,revert)?;
    Ok(())
}
pub fn ensure_plain_tree(root:&Path)->Result<()>{
    use std::os::windows::fs::MetadataExt;
    for entry in std::fs::read_dir(root)?{
        let p=entry?.path();
        let m=std::fs::symlink_metadata(&p)?;
        ensure!(m.file_attributes()&SPECIAL_ATTRS==0,"unresolved placeholder or reparse point: {}",p.display());
        if m.is_dir(){ensure_plain_tree(&p)?;}
    }
    Ok(())
}
pub fn check_agent_idle()->Result<()>{
    use anyhow::Context;
    hr(unsafe{cs_check_agent_idle()}).context("another installed CloudSync agent is running")?;
    Ok(())
}
pub fn check_workspace_retire_idle()->Result<()>{
    hr(unsafe{cs_check_workspace_retire_idle()}).context("CloudSync agent or drive helper is active; disconnect before removal")?;
    Ok(())
}
pub fn prepare_uninstall()->Result<()>{
    use std::os::windows::ffi::OsStringExt;
    check_agent_idle()?;
    let mut root=vec![0u16;32768];
    let status=hr(unsafe{cs_desktop_root(root.as_mut_ptr(),root.len() as u32)})?;
    if status==0{
        let n=root.iter().position(|&c|c==0).ok_or_else(||anyhow::anyhow!("invalid desktop root"))?;
        ensure!(n>0,"empty desktop root");
        let root=std::path::PathBuf::from(std::ffi::OsString::from_wide(&root[..n]));
        detach(&root,None,None)?;
    }
    Ok(())
}
pub fn detach(root:&Path,endpoint:Option<String>,token:Option<String>)->Result<()>{
    expose_placeholders()?;
    let root=root.canonicalize()?;
    if !owned_root(&root)?{
        use std::os::windows::fs::MetadataExt;
        ensure!(std::fs::symlink_metadata(&root)?.file_attributes()&SPECIAL_ATTRS==0,"unresolved sync root");
        return finish_machine_terminal_if_plain(&root);
    }
    let endpoint_is_local_only=endpoint.is_none();
    let mut provider=if let Some(endpoint)=endpoint{
        let token=token.ok_or_else(||anyhow::anyhow!("access token required to download online-only files"))?;
        ensure!(token.len()>=16,"token must contain at least 16 characters");
        let u=reqwest::Url::parse(&endpoint)?;
        ensure!(matches!(u.scheme(),"http"|"https")&&u.host().is_some()&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none(),"invalid endpoint");
        Some(Provider::start(&root,endpoint.trim_end_matches('/').into(),token)?)
    }else{None};
    if let Some(provider)=provider.as_mut(){
        hydrate_tree(&root)?;
        provider.disconnect()?;
    }
    drop(provider);
    if endpoint_is_local_only{check_local_revert_tree(&root)?;}
    // Recheck without network access before invoking an API that deletes
    // dehydrated placeholders. No placeholder is left to remove.
    revert_tree(&root,false)?;
    ensure_plain_tree(&root)?;
    unregister(&root)
}
fn ancestor_dirs_to_root(target:&Path,root:&Path)->Vec<std::path::PathBuf>{
    let mut out=Vec::new();
    let mut cur=target.parent();
    while let Some(dir)=cur{
        if !dir.starts_with(root){break;}
        out.push(dir.to_path_buf());
        if dir==root{break;}
        cur=dir.parent();
    }
    out
}
extern "C" fn read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32,request:*const c_void)->i32{
    let r=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid Cloud Filter request");
        let net=unsafe{&*(ctx as *const Network)};
        let id=parse(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let out=unsafe{std::slice::from_raw_parts_mut(data,len as usize)};
        let start=offset as u64;let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        let total=id.entry.size;
        ensure!(end<=total,"range out of bounds");
        let target=id.path.split('/').filter(|s|!s.is_empty()).fold(net.root.clone(),|acc,seg|acc.join(seg));
        let _active=DirectoryActivity::begin(&id.path);
        let ancestors=ancestor_dirs_to_root(&target,&net.root);
        struct DirectoryRead(*mut c_void,i64);
        impl Drop for DirectoryRead{
            fn drop(&mut self){unsafe{cs_end_directory_read(self.0,self.1)}}
        }
        let _directory_reads:Vec<_>=ancestors.iter().filter_map(|path|{
            let mut stamp=0;
            let h=unsafe{cs_begin_directory_read(wide(path).as_ptr(),&mut stamp)};
            (!h.is_null()).then(||DirectoryRead(h,stamp))
        }).collect();
        hydration::run(request,start,len,|progress|{
            let m:Manifest=net.http.get(format!("{}/v1/manifest",net.endpoint)).bearer_auth(&net.token).query(&[("path",&id.path),("hash",&id.entry.hash),("object_id",&id.entry.object_id)]).send_io()?.error_for_status()?.json()?;
            ensure!(m.valid()&&m.entry().same(&id.entry),"version unavailable");
            let workers=crate::transfer::threads_for(total);
            let first=m.chunks.partition_point(|c|c.offset+c.len as u64<=start);
            let last=m.chunks.partition_point(|c|c.offset<end);
            let out=std::sync::Mutex::new(out);
            for window in m.chunks[first..last].chunks(workers){
                crate::transfer::parallel(window.len(),workers,|index|{
                    let c=&window[index];
                    let response=net.http.get(format!("{}/v1/chunk",net.endpoint)).bearer_auth(&net.token).header("x-cloudsync-accept-encoding","zstd").query(&[("path",id.path.clone()),("hash",id.entry.hash.clone()),("object_id",id.entry.object_id.clone()),("offset",c.offset.to_string()),("len",c.len.to_string()),("chunk_hash",c.hash.clone())]).send_io()?.error_for_status()?;
                    let bytes=crate::client::bounded_chunk(response,c)?;
                    let a=start.max(c.offset);let z=end.min(c.offset+c.len as u64);
                    out.lock().map_err(|_|anyhow::anyhow!("hydration buffer unavailable"))?[(a-start) as usize..(z-start) as usize].copy_from_slice(&bytes[(a-c.offset) as usize..(z-c.offset) as usize]);
                    Ok(())
                })?;
                // A compressed or unverified chunk is not a plaintext range.
                // Only count the contiguous window after all digests match.
                let c=window.last().context("empty hydration window")?;
                let z=end.min(c.offset+c.len as u64);
                progress.received(start,(z-start) as usize);
            }
            Ok(())
        })
    });
    match r{Ok(Ok(()))=>0,_=>1}
}


/// Repository-backed Cloud Filter connection. The callback owns only a shared
/// read session and never requires the synchronization database lock.
pub struct ResticCloud{ptr:*mut c_void,pub(crate) directories:DirectoryFeedback,_session:Option<Box<crate::restic::SharedSession>>,_machine_witness:Option<MachineWitness>}
impl ResticCloud{
    pub fn start(root:&Path,session:crate::restic::SharedSession)->Result<Self>{
        Self::start_with_pause_hydration(root,session,false)
    }
    pub fn start_with_pause_hydration(root:&Path,session:crate::restic::SharedSession,reject_initial:bool)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(session);let mut ptr=std::ptr::null_mut();
        connection_checkpoint("owner");
        let (machine_witness,was_owned)=arm_machine_witness(root)?;
        connection_checkpoint("events");
        if let Err(err)=hr(unsafe{cs_connect(wide(root).as_ptr(),restic_read_range,async_io::submit,cache_progress::callback(),(&mut *context as *mut crate::restic::SharedSession).cast(),i32::from(reject_initial),0,native_checkpoint,&mut ptr)}){
            clear_failed_fresh_machine_witness(root,machine_witness,was_owned);
            return Err(err);
        }
        connection_checkpoint("ready");
                provider_search_maintenance(ptr);
        provider_explorer_health(ptr,true);
        let _=exclude_internal_work_dir(root);
        Ok(Self{ptr,directories:Default::default(),_session:Some(context),_machine_witness:machine_witness})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    pub(crate) fn maintain_search_index(&self){provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    /// Applies only to new Cloud Filter hydrate requests, never local resident bytes.
    pub fn set_pause_hydration_reject(&self,reject:bool)->Result<()>{
        hr(unsafe{cs_set_pause_hydration_reject(self.ptr,i32::from(reject))})?;Ok(())
    }
    pub fn create(&self,p:&Path,r:&crate::restic::Reference,modified:u64)->Result<()>{
        let b=restic_identity(r)?;
        let parent=p.parent().ok_or_else(||anyhow::anyhow!("missing placeholder parent"))?;
        let name=p.file_name().ok_or_else(||anyhow::anyhow!("missing placeholder name"))?;
        hr(unsafe{cs_create_version(wide(parent).as_ptr(),wide(Path::new(name)).as_ptr(),i64::try_from(r.size)?,modified,b.as_ptr(),b.len() as u32)})?;Ok(())
    }
    pub fn update(&self,p:&Path,old:&crate::restic::Reference,new:&crate::restic::Reference)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.state!=0&&d.pin!=3&&parse_restic(&d.identity)?==*old&&d.size==old.size,"local file changed");
        let next=restic_identity(new)?;
        if next==d.identity{
            if d.state==1{refresh_verified_item(p);}
            return Ok(())
        }
        let status=if old.content_id==new.content_id&&old.size==new.size{
            unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)}
        }else{
            ensure!(d.state==1,"locally modified file");
            unsafe{cs_replace(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)}
        };
        ensure!(async_io::finish_replace(p,&next,status)?==0,"placeholder changed");Ok(())
    }
    pub fn remove(&self,p:&Path,old:&crate::restic::Reference)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.state==1&&d.pin!=3&&parse_restic(&d.identity)?==*old,"local file changed");
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,std::ptr::null(),0,0,1)})?==0,"placeholder changed");Ok(())
    }
    pub fn mark(&self,p:&Path,r:&crate::restic::Reference)->Result<bool>{
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(p)?;
            Ok((file_id(p)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;
        // Release the session lock before reading: a partial file can invoke
        // the hydration callback on a different thread.
        let plan=self._session.as_ref().context("repository session unavailable")?.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.verification_plan(r)?;
        let verified=plan.verify(p)?;
        if !verified||before!=stamp()?||before.1!=r.size{return Ok(false)}
        let b=restic_identity(r)?;
        let (v,i)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid local file identity"))?;
        hr(unsafe{cs_mark(wide(p).as_ptr(),b.as_ptr(),b.len() as u32,r.size,before.2,u64::from_str_radix(v,16)?,u64::from_str_radix(i,16)?)})?;
        Ok(true)
    }
    pub fn policy(&self,p:&Path,exclude:bool,allow_release:bool)->Result<()>{
        use std::os::windows::fs::MetadataExt;
        let m=std::fs::symlink_metadata(p)?;
        if m.file_type().is_symlink(){return Ok(())}
        let d=if is_placeholder(p){details(p)?}else{None};
        let action=if exclude{1}else if let Some(d)=&d{
            if d.pin==3||d.identity==EXCLUDED_ID||d.pin==1{0}
            else if parse_resident_hash(&d.identity).is_some(){return Ok(())}
            else if !m.is_dir()&&d.pin==2&&allow_release&&d.state==1&&d.on_disk>0{
                let r=parse_restic(&d.identity)?;
                let session=self._session.as_ref().context("repository session unavailable")?.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
                session.snapshot_available(&r)?;session.reference_node(&r)?;
                2
            }else{return Ok(())}
        }else{return Ok(())};
        if let Some(d)=&d{if !(m.is_dir()&&directory_marker(&d.identity)){validate_identity(&d.identity)?;}}
        if d.is_none()&&m.file_attributes()&SPECIAL_ATTRS!=0{return Ok(())}
        let id=d.as_ref().map_or(&[][..],|d|d.identity.as_slice());
        let result=if action==2 {cache_progress::release(p,id)}
            else{async_io::apply_policy(p,id,action)};
        if result.is_ok() && (exclude || d.as_ref().is_some_and(|prior|prior.pin==PIN_EXCLUDED||prior.identity==EXCLUDED_ID)){
            publish_inclusion(p,exclude);
        }
        if exclude&&d.is_none(){if let Err(e)=result{eprintln!("Excluded local item: {e:#}");}return Ok(())}
        result.map(|_|())
    }
}
impl ResticCloud{
    pub fn disconnect(&mut self)->Result<()>{self.disconnect_inner(false)}
    fn disconnect_inner(&mut self,terminal:bool)->Result<()>{
        hr(unsafe{cs_disconnect(self.ptr,i32::from(terminal))})?;
        self.ptr=std::ptr::null_mut();self._machine_witness.take();Ok(())
    }
}
impl Drop for ResticCloud{
    fn drop(&mut self){
        if let Err(e)=self.disconnect_inner(true){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            if let Some(witness)=self._machine_witness.take(){let _=Box::leak(Box::new(witness));}
            if let Some(session)=self._session.take(){let _=Box::leak(session);}
        }
    }
}
extern "C" fn restic_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32,request:*const c_void)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid repository read request");
        let r=parse_restic(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let _active=DirectoryActivity::begin(&r.path);
        let session=unsafe{&*(ctx as *const crate::restic::SharedSession)};
        // The repository exposes one authenticated plaintext buffer, not
        // transport offsets. Native delivery advances it after read returns.
        hydration::run(request,offset as u64,len,|_|{
            // Another request may hold the session while suspended on this
            // same executor. Keep the native lease and yield on contention.
            let session=loop{
                match session.try_lock(){
                    Ok(guard)=>break guard,
                    Err(std::sync::TryLockError::WouldBlock)=>cloudsync_transfer_io::sleep(Duration::from_millis(2)),
                    Err(std::sync::TryLockError::Poisoned(_))=>anyhow::bail!("repository session unavailable"),
                }
            };
            let bytes=session.read_reference(&r,offset as u64,len as usize)?;
            unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
            Ok(())
        })
    });
    match result{Ok(Ok(()))=>0,_=>1}
}

// The selection-status walk is independent of WPS's ordinary dot-name
// scanner. Transaction siblings must not be converted to exclusion markers
// or have pin/property state changed before the journal can inspect them.
// Do not broaden this to ordinary hidden names: their existing policy stays.
fn wps_exclusion_transaction_name(name:&str)->bool{
    crate::local_apply_contract::reserved(name)
}
#[cfg(test)]
#[test]
fn wps_exclusion_reserved_transaction_only_preserves_hidden_policy(){
    let stage=format!("Team/.cloudsync-localapply-stage-{}.tmp","a".repeat(64));
    let held=format!("Team/.cloudsync-localapply-quarantine-{}.tmp","b".repeat(64));
    assert!(wps_exclusion_transaction_name(&stage));
    assert!(wps_exclusion_transaction_name(&held.to_ascii_uppercase()));
    assert!(wps_exclusion_transaction_name(&format!("{stage}/descendant")));
    assert!(wps_exclusion_transaction_name("Team/.cloudsync-localapply-history-v2/file"));
    assert!(!wps_exclusion_transaction_name("Team/.ordinary-user-hidden"));
    assert!(!wps_exclusion_transaction_name("Team/.ordinary-hidden/subfile"));
    assert!(!wps_exclusion_transaction_name(&format!("Team/.cloudsync-localapply-stage-{}.tmp","a".repeat(63))));
    assert!(!wps_exclusion_transaction_name("Team/ordinary.txt"));
}

/// State shared with Cloud Filter callbacks for a WPS-backed sync root.
/// Connected reads reuse the agent's client. A standalone detach checks
/// the existing index once when the first missing range is requested.
pub struct WpsReadContext {
    root: std::path::PathBuf,
    state_dir: Option<std::path::PathBuf>,
    open: Box<dyn Fn()->Result<Arc<WpsClient>> + Send + Sync>,
    client: tokio::sync::OnceCell<Option<Arc<WpsClient>>>,
    decrypt_errors: std::sync::Mutex<std::collections::HashSet<String>>,
}
/// Online-only Cloud Filter projection of WPS cloud files.
pub struct WpsCloud{ptr:*mut c_void,pub(crate) directories:DirectoryFeedback,_context:Option<Box<WpsReadContext>>,
    refresh_exclusions:std::cell::Cell<bool>,
    outside_scope:std::cell::RefCell<scope_feedback::OutsideScope>,
    scope:Option<selection_scope::ScopeQueue>,scope_root:Option<(u64,u64)>,_machine_witness:Option<Arc<MachineWitness>>}
fn split_file_identity(p:&Path)->Option<(u64,u64)>{
    let identity=file_id(p).ok()?;let (v,i)=identity.split_once(':')?;
    Some((u64::from_str_radix(v,16).ok()?,u64::from_str_radix(i,16).ok()?))
}
struct ScopeCurrent<'a>{f:&'a dyn Fn()->bool}
extern "C" fn scope_current(context:*mut c_void)->i32{
    if context.is_null(){return 0}
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        let current=unsafe{&*context.cast::<ScopeCurrent<'_>>()};
        i32::from((current.f)())
    })).unwrap_or(0)
}
fn start_selection_scope(root:&Path,machine_witness:Option<Arc<MachineWitness>>)->(Option<selection_scope::ScopeQueue>,Option<(u64,u64)>){
    if unsafe{cs_shell_selection_scope_qualified(wide(root).as_ptr())}!=0{return (None,None)}
    let Some((volume,file))=split_file_identity(root) else{return (None,None)};
    let q=selection_scope::ScopeQueue::start_with_guard(format!("{volume:x}:{file:x}"),machine_witness,|w,current|{
        let mut ctx=ScopeCurrent{f:current};
        (unsafe{cs_shell_publish_selection_scope(wide(&w.root).as_ptr(),wide(&w.path).as_ptr(),w.root_volume,w.root_file,
            w.volume,w.file_id,w.identity.as_ptr(),w.identity.len() as u32,i32::from(w.excluded),scope_current,
            (&mut ctx as *mut ScopeCurrent<'_>).cast())})==0
    });
    (q,Some((volume,file)))
}
impl WpsCloud{
    pub fn start(root:&Path,client:Arc<WpsClient>)->Result<Self>{
        Self::start_with_pause_hydration(root,client,false)
    }
    pub fn start_with_pause_hydration(root:&Path,client:Arc<WpsClient>,reject_initial:bool)->Result<Self>{
        Self::start_with_pause_hydration_and_state(root,client,reject_initial,None)
    }
    pub fn start_with_pause_hydration_and_state(root:&Path,client:Arc<WpsClient>,reject_initial:bool,state_dir:Option<std::path::PathBuf>)->Result<Self>{
        Self::connect_reader(root,move||Ok(client.clone()),reject_initial,state_dir)
    }
    /// Fully resident files can be detached offline. Only the first fetch
    /// needs to open the client and qualify the original account and scope.
    pub(crate) fn start_for_detach(root:&Path,open:impl Fn()->Result<Arc<WpsClient>>+Send+Sync+'static)->Result<Self>{
        Self::connect_reader(root,open,false,None)
    }
    fn connect_reader(root:&Path,open:impl Fn()->Result<Arc<WpsClient>>+Send+Sync+'static,reject_initial:bool,state_dir:Option<std::path::PathBuf>)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(WpsReadContext{root:root.to_path_buf(),state_dir,open:Box::new(open),client:Default::default(),decrypt_errors:Default::default()});let mut ptr=std::ptr::null_mut();
        connection_checkpoint("owner");
        let (machine_witness,was_owned)=arm_machine_witness(root)?;
        connection_checkpoint("events");
        if let Err(err)=hr(unsafe{cs_connect(wide(root).as_ptr(),wps_read_range,async_io::submit,cache_progress::callback(),(&mut *context as *mut WpsReadContext).cast(),i32::from(reject_initial),1,native_checkpoint,&mut ptr)}){
            clear_failed_fresh_machine_witness(root,machine_witness,was_owned);
            return Err(err);
        }
        // The driver already borrows context. Install the disconnect guard
        // before optional scope registration can fail or unwind.
        let mut provider=Self{ptr,directories:Default::default(),_context:Some(context),
            refresh_exclusions:std::cell::Cell::new(true),outside_scope:Default::default(),
            scope:None,scope_root:None,_machine_witness:machine_witness.map(Arc::new)};
        connection_checkpoint("connected");
        // Keep machine admission alive if a bounded close outlives the owner.
        connection_checkpoint("scope");
        (provider.scope,provider.scope_root)=start_selection_scope(root,provider._machine_witness.clone());
        connection_checkpoint("ready");
                provider_search_maintenance(ptr);
        provider_explorer_health(ptr,true);
        let _=exclude_internal_work_dir(root);
        Ok(provider)
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    pub(crate) fn maintain_search_index(&self){provider_search_maintenance(self.ptr);provider_explorer_health(self.ptr,false);}
    /// Applies only to new Cloud Filter hydrate requests, never local resident bytes.
    pub fn set_pause_hydration_reject(&self,reject:bool)->Result<()>{
        hr(unsafe{cs_set_pause_hydration_reject(self.ptr,i32::from(reject))})?;Ok(())
    }
    pub(crate) fn refresh_outside_scope(&self,w:&crate::model::Workspace,prefixes:&[String],changes:Option<&std::collections::BTreeMap<String,bool>>){
        if w.verify().is_err(){return;}
        let mut outside=self.outside_scope.borrow_mut();
        if let Some(paths)=changes {
            outside.changed(&w.root,prefixes,paths);
        }else{
            outside.refresh(&w.root,prefixes);
        }
    }
    pub(crate) fn force_refresh_exclusions(&self){
        self.refresh_exclusions.set(true);
    }
    pub(crate) fn finish_scope_moves(&self,w:&crate::model::Workspace,entries:&crate::model::Entries){
        self.outside_scope.borrow_mut().finish_moves(w,entries);
    }
    /// Apply WPS rule presentation without fetching the contents of excluded
    /// placeholders. Ordinary excluded items use the existing local marker;
    /// provider placeholders retain their remote identity and available ranges.
    /// Foreign reparse points and the workspace's internal directory are skipped.
    pub fn reconcile_exclusions(&self,w:&crate::model::Workspace,prefixes:&[String],rules:&crate::exclusions::Rules)->Result<()>{
        use std::os::windows::fs::MetadataExt;
        w.verify()?;
        // Already checked before the network pass. Reuse the result for
        // the menu's per-pass cache without another directory enumeration.
        self.outside_scope.borrow().publish_cached();
        // A persisted pin proves exclusion, not that the current icon was
        // published. Upgrade legacy badges once per provider attachment.
        let refresh_badge=|path:&Path,excluded:bool|{
            if excluded && self.refresh_exclusions.get(){publish_inclusion(path,true);}
        };
        let epoch=self.scope.as_ref().and_then(|q|{
            match serde_json::to_vec(rules){
                Ok(v) if v.len()<=1024*1024=>q.snapshot(*blake3::hash(&v).as_bytes()),
                _=>{let _=q.close(Duration::from_millis(0));None}
            }
        });
        let mut scope_scan=self.scope.as_ref().zip(epoch).and_then(|(q,e)|q.scan(e));
        let mut enqueue_scope=|path:&Path,expected:&[u8],excluded:bool,before:Option<(u64,u64)>|{
            let (Some(scan),Some((root_volume,root_file)),Some((volume,file_id)))=
                (scope_scan.as_mut(),self.scope_root,before) else{return};
            if !scan.wants_path(path)||!selection_scope::scope_path_valid(&w.root,path)||split_file_identity(&w.root)!=Some((root_volume,root_file))||
                split_file_identity(path)!=Some((volume,file_id)){return;}
            let Ok(Some(d))=details(path) else{return;};
            let Ok(id)=parse_wps(&d.identity) else{return};
            let Some(relative)=path.strip_prefix(&w.root).ok().and_then(Path::to_str) else{return};
            if d.identity!=expected||(d.pin==PIN_EXCLUDED)!=excluded||id.path!=relative.replace('\\',"/"){return;}
            scan.offer(selection_scope::Witness{root:w.root.clone(),path:path.to_owned(),root_volume,root_file,
                volume,file_id,identity:d.identity,excluded});
        };
        for prefix in prefixes{
            let root=w.path(prefix)?;
            let mut entries=walkdir::WalkDir::new(&root).into_iter();
            while let Some(entry)=entries.next(){
                let entry=entry?;
                let path=entry.path();
                let name=path.strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\u{005c}',"/");
                if !valid_path(&name)||entry.file_name().to_string_lossy().eq_ignore_ascii_case(crate::model::WORK)||wps_exclusion_transaction_name(&name){
                    if entry.file_type().is_dir(){entries.skip_current_dir();}
                    continue;
                }
                let meta=std::fs::symlink_metadata(path)?;
                let marked=is_placeholder(path);
                if meta.file_type().is_symlink()||(!marked&&meta.file_attributes()&0x400!=0){
                    if entry.file_type().is_dir(){entries.skip_current_dir();}
                    continue;
                }
                let exclude=rules.excludes(&name);
                if !exclude && self.refresh_exclusions.get() && (!marked || meta.is_dir()){
                    scope_feedback::clear_after_move(path);
                }
                let result=if marked{
                    let Some(d)=details(path)? else{continue;};
                    if d.identity==EXCLUDED_ID{
                        if exclude&&d.pin==PIN_EXCLUDED{refresh_badge(path,true);continue;}
                        async_io::apply_policy(path,&d.identity,i32::from(exclude))
                    }else if meta.is_dir() && directory_marker(&d.identity) {
                        // Our fully enumerated directory has no WPS file token.
                        // Continue traversal so descendant pin changes still run.
                        if (d.pin==PIN_EXCLUDED)==exclude{refresh_badge(path,exclude);continue;}
                        hr(unsafe{cs_exclusion_pin(wide(path).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,i32::from(exclude))})
                    }else if parse_resident_hash(&d.identity).is_some() {
                        if exclude{
                            if d.pin==PIN_EXCLUDED{refresh_badge(path,true);continue;}
                            hr(unsafe{cs_exclusion_pin(wide(path).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,1)})
                        }else{
                            if d.pin!=PIN_EXCLUDED{continue;}
                            async_io::apply_policy(path,&d.identity,0)
                        }
                    }else if parse_wps(&d.identity).is_ok(){
                        let before=if epoch.is_some()&&selection_scope::scope_path_valid(&w.root,path)&&!meta.is_dir(){
                            split_file_identity(path)
                        }else{None};
                        if (d.pin==PIN_EXCLUDED)==exclude{
                            refresh_badge(path,exclude);
                            enqueue_scope(path,&d.identity,exclude,before);
                            continue;
                        }
                        let result=hr(unsafe{cs_exclusion_pin(wide(path).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,i32::from(exclude))});
                        if result.as_ref().is_ok_and(|code|*code==0){enqueue_scope(path,&d.identity,exclude,before);}
                        result
                    }else{
                        if entry.file_type().is_dir(){entries.skip_current_dir();}
                        continue;
                    }
                }else{
                    if !exclude||meta.file_attributes()&SPECIAL_ATTRS!=0{continue;}
                    async_io::apply_policy(path,&[],1)
                };
                if let Err(error)=result{
                    // The inclusion must not be scanned until a local marker
                    // has actually been removed; otherwise it may be reuploaded.
                    if !exclude{return Err(error).context("clear WPS exclusion state");}
                    eprintln!("WPS exclusion icon unavailable for {name}: {error:#}");
                }else{
                    publish_inclusion(path,exclude);
                }
            }
        }
        self.refresh_exclusions.set(false);
        drop(enqueue_scope);
        if let (Some(q),Some(scan))=(&self.scope,scope_scan){
            if !q.admit_scan(scan){eprintln!("Explorer selection scope scan deferred; synchronization unaffected.");}
        }
        Ok(())
    }
    /// Create a new offline placeholder with the remote size and timestamp.
    pub fn create(&self,p:&Path,id:&WpsIdentity)->Result<()>{
        let b=wps_identity(id)?;
        let parent=p.parent().ok_or_else(||anyhow::anyhow!("missing placeholder parent"))?;
        let name=p.file_name().ok_or_else(||anyhow::anyhow!("missing placeholder name"))?;
        hr(unsafe{cs_create_version(wide(parent).as_ptr(),wide(Path::new(name)).as_ptr(),i64::try_from(id.size)?,id.modified_nanos(),b.as_ptr(),b.len() as u32)})?;
        Ok(())
    }
    /// Update only the namespace/version identity of a renamed placeholder while
    /// preserving hydrated ranges, data and pin state.
    pub fn reidentify(&self,p:&Path,old:&WpsIdentity,new:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let current=parse_wps(&d.identity)?;
        ensure!(current==*old&&d.size==old.size,"placeholder changed before identity update");
        ensure!(new.group_id==old.group_id&&new.file_id==old.file_id&&new.size==old.size,"placeholder content changed during rename");
        let next=wps_identity(new)?;
        if next==d.identity&&d.state==1{return Ok(())}
        ensure!(d.state!=0,"locally modified placeholder");
        let r=unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)};
        ensure!(hr(r)?==0,"placeholder changed before identity update");Ok(())
    }
    /// Replace a clean placeholder with a newer remote version without
    /// hydrating it. An unchanged version only needs a namespace/mtime update.
    pub fn update(&self,p:&Path,old:&WpsIdentity,new:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let current=parse_wps(&d.identity)?;
        ensure!(current.same_object(old)&&d.size==old.size,"placeholder changed before update");
        let next=wps_identity(new)?;
        ensure!(d.state!=0,"locally modified placeholder");
        if d.identity==next{
            if d.state==1{return Ok(())}
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)})?==0,"placeholder changed before update");
            return Ok(());
        }
        if current.same_version(new){
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)})?==0,"placeholder changed before update");
            return Ok(());
        }
        // A renamed placeholder may have lost its in-sync bit without any data
        // changes. Mark the previous version in sync first so it can be replaced.
        let mut previous=d.identity.clone();
        if d.state==2{
            let settled=WpsIdentity::new(&new.path,current.group_id,current.file_id,current.fver,current.size,current.remote_mtime,&current.fsha);
            let settled_bytes=wps_identity(&settled)?;
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,settled_bytes.as_ptr(),settled_bytes.len() as u32,settled.size)})?==0,"placeholder changed before update");
            previous=settled_bytes;
        }
        ensure!(async_io::finish_replace(p,&next,unsafe{cs_replace(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)})?==0,"placeholder changed before update");
        Ok(())
    }
    /// Remove a clean placeholder without hydrating or touching unrelated data.
    pub fn remove(&self,p:&Path,current:&WpsIdentity)->Result<()>{
        let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
        ensure!(d.pin!=3&&d.identity!=EXCLUDED_ID,"placeholder is excluded");
        let observed=parse_wps(&d.identity)?;
        ensure!(observed==*current&&d.size==current.size,"placeholder changed before removal");
        ensure!(d.state!=0,"locally modified placeholder");
        let mut previous=d.identity.clone();
        if d.state==2{
            let settled=WpsIdentity::new(&current.path,current.group_id,current.file_id,current.fver,current.size,current.remote_mtime,&current.fsha);
            let settled_bytes=wps_identity(&settled)?;
            ensure!(hr(unsafe{cs_reidentify(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,settled_bytes.as_ptr(),settled_bytes.len() as u32,settled.size)})?==0,"placeholder changed before removal");
            previous=settled_bytes;
        }
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,std::ptr::null(),0,0,1)})?==0,"placeholder changed before removal");
        Ok(())
    }
    /// Turn a locally edited (now uploaded) placeholder back into a clean
    /// placeholder for the new remote version. The caller has already verified
    /// that the file content matches `expected`.
    pub fn mark(&self,p:&Path,id:&WpsIdentity,expected:&Entry)->Result<()>{
        let b=wps_identity(id)?;
        let stamp=||->Result<(String,u64,u64)>{
            let m=std::fs::metadata(p)?;
            Ok((file_id(p)?,m.len(),m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64))
        };
        let before=stamp()?;
        crate::model::verify_file(p,expected)?;
        ensure!(before==stamp()?&&before.1==id.size,"local file changed before marking it in sync");
        let (volume,file)=before.0.split_once(':').ok_or_else(||anyhow::anyhow!("invalid local file identity"))?;
        hr(unsafe{cs_mark(wide(p).as_ptr(),b.as_ptr(),b.len() as u32,id.size,before.2,u64::from_str_radix(volume,16)?,u64::from_str_radix(file,16)?)})?;
        Ok(())
    }
    /// Convert one placeholder to an ordinary local file, keeping its data.
    pub fn revert_local(&self,p:&Path)->Result<()>{
        if !is_placeholder(p){return Ok(())}
        keep_local(p)?;
        ensure!(hr(unsafe{cs_revert(wide(p).as_ptr(),0)})?==0,"placeholder changed before restoring the local file");
        Ok(())
    }
}
impl WpsCloud{
    pub fn disconnect(&mut self)->Result<()>{self.disconnect_inner(false)}
    fn disconnect_inner(&mut self,terminal:bool)->Result<()>{
        // Close new hydrate admission before even the bounded scope-queue drain.
        hr(unsafe{cs_begin_disconnect(self.ptr)})?;
        if let Some(queue)=self.scope.take(){
            let result=queue.close(Duration::from_millis(250));
            if result!=selection_scope::Drain::Completed{
                eprintln!("Explorer selection scope feedback incomplete or not confirmed at disconnect.");
            }
        }
        hr(unsafe{cs_disconnect(self.ptr,i32::from(terminal))})?;
        self.ptr=std::ptr::null_mut();self._machine_witness.take();Ok(())
    }
}
impl Drop for WpsCloud{
    fn drop(&mut self){
        if let Err(e)=self.disconnect_inner(true){
            eprintln!("Cloud Filter disconnect failed: {e:#}");
            if let Some(witness)=self._machine_witness.take(){let _=Box::leak(Box::new(witness));}
            // The driver may still invoke the read callback after a failed
            // disconnect. Keep the shared client context valid until exit.
            if let Some(context)=self._context.take(){let _=Box::leak(context);}
        }
    }
}
extern "C" fn wps_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32,request:*const c_void)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid WPS Cloud Filter read request");
        let identity=parse_wps(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let start=offset as u64;
        let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        ensure!(end<=identity.size,"WPS range out of bounds");
        if len==0{return Ok(());}
        let _active=DirectoryActivity::begin(&identity.path);
        let context=unsafe{&*(ctx as *const WpsReadContext)};
        hydration::run(request,start,len,|progress|{
            let client=cloudsync_transfer_io::wait(context.client.get_or_init(||async{(context.open)().ok()})).as_ref()
                .context("WPS account or synchronization scope unavailable")?;
            // Storage tickets target the current object, including same-size replacements.
            let verify_revision=||->Result<()>{
                let file=client.metadata(identity.file_id)?;
                ensure!(!file.deleted && file.ftype.eq_ignore_ascii_case("file")
                    && file.groupid==identity.group_id && file.id==identity.file_id
                    && file.fver>0 && file.fver==identity.fver
                    && u64::try_from(file.fsize).ok()==Some(identity.size)
                    && (identity.fsha.is_empty()||file.fsha.eq_ignore_ascii_case(&identity.fsha)),
                    "WPS placeholder revision changed");
                Ok(())
            };
            verify_revision()?;
            // The callback owns at most 4 MiB. Divide only a substantial read and
            // verify the placeholder revision on both sides of the whole window.
            let workers=client.transfer_threads(identity.size);
            let path_is_transformed=client.resolve_transform_for_path(&identity.path).map(|e|{
                e.encrypt || (e.compress!=wps365_sdk::transform::CompressModeV2::Off && !wps365_sdk::transform::is_high_entropy_extension(&identity.path))
            }).unwrap_or(true);
            let local_path=context.root.join(identity.path.replace('/',"\\"));
            let err_key=identity.path.to_lowercase();
            let ordinary=||client.read_range_observed_for_path(identity.group_id,identity.file_id,&identity.path,start,len as usize,
                Some(identity.size),|received|progress.received(start,received));
            let read_result=(||->Result<Vec<u8>>{
                if !path_is_transformed && workers>1 && len>=512*1024 {
                    let mut output=Vec::with_capacity(len as usize);
                    let session=client.range_session_for_path(identity.group_id,identity.file_id,&identity.path,identity.size)?;
                    match crate::transfer::ordered_async_ranges(start,u64::from(len),workers,
                        |at,n| crate::wps::sync::range_part(&session,at,n,move |received|progress.received(at,received)),
                        |part|{output.extend_from_slice(part);Ok(())}){
                        Ok(())=>Ok(output),
                        Err(e) if e.is::<wps365_sdk::client::RangeIgnored>()=>ordinary(),
                        Err(e)=>Err(e),
                    }
                }else{ordinary()}
            })();
            let bytes=match read_result{
                Ok(b)=>b,
                Err(err)=>{
                    if let Some(kind)=crate::storage_transforms::classify_decrypt_failure(&err){
                        if let Ok(mut set)=context.decrypt_errors.lock(){set.insert(err_key);}
                        crate::storage_transforms::report_decrypt_error(Some(&local_path),&identity.path,kind,true);
                    }
                    return Err(err);
                }
            };
            if !path_is_transformed && start==0 && identity.size>=wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64{
                match wps365_sdk::transform::probe_self_describing_header(&bytes){
                    wps365_sdk::transform::SelfDescribingKind::RcloneCrypt=>{
                        let has_key=client.transform_policy().is_some_and(|p|p.has_crypt_key());
                        if has_key{
                            if let Some(sd)=&context.state_dir{
                                let _=crate::storage_transforms::DiscoveredCodecs::record(sd,&identity.path,"crypt");
                            }
                            anyhow::bail!("encrypted WPS file {} queued for decryption materialization",identity.path);
                        }
                        if let Ok(mut set)=context.decrypt_errors.lock(){set.insert(err_key);}
                        crate::storage_transforms::report_decrypt_error(Some(&local_path),&identity.path,crate::storage_transforms::DecryptFailureKind::MissingKey,true);
                        anyhow::bail!("encrypted WPS file {} requires decryption key",identity.path);
                    }
                    wps365_sdk::transform::SelfDescribingKind::CsComp(hdr)=>{
                        if let Some(sd)=&context.state_dir{
                            let _=crate::storage_transforms::DiscoveredCodecs::record(sd,&identity.path,hdr.codec_tag());
                        }
                        anyhow::bail!("self-describing compressed WPS file {} ({}) must be materialized before reading",identity.path,hdr.codec_tag());
                    }
                    wps365_sdk::transform::SelfDescribingKind::Plain=>{}
                }
            }
            verify_revision()?;
            ensure!(bytes.len()==len as usize,"WPS range length mismatch");
            unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
            if context.decrypt_errors.lock().ok().is_some_and(|mut set|set.remove(&err_key)){
                crate::storage_transforms::clear_decrypt_error(Some(&local_path));
            }
            Ok(())
        })
    });
    match result{Ok(Ok(()))=>0,_=>1}
}

#[cfg(test)]
mod pin_reconcile_tests{
    use super::*;

    #[test]
    fn pin_reconcile_hydrates_pinned_and_releases_only_clean_unpinned_files(){
        // Explorer pin or attributed pinned state on a partial placeholder.
        assert_eq!(pin_action(PIN_PINNED,1,100,0,None),PinAction::Hydrate);
        assert_eq!(pin_action(PIN_PINNED,1,100,64,None),PinAction::Hydrate);
        assert_eq!(pin_action(PIN_PINNED,2,100,0,None),PinAction::Hydrate,"state 2 has no modified data; hydration is safe");
        assert_eq!(pin_action(PIN_PINNED,0,100,0,None),PinAction::Hydrate,"pinned dirty files are hydrated without dehydrating edits");
        assert_eq!(pin_action(PIN_PINNED,1,100,100,None),PinAction::None);
        assert_eq!(pin_action(PIN_PINNED,1,0,0,None),PinAction::None,"empty pinned file is already complete");

        // Free up space / unpin.
        assert_eq!(pin_action(PIN_UNPINNED,1,100,100,None),PinAction::Dehydrate);
        assert_eq!(pin_action(PIN_UNPINNED,1,100,64,None),PinAction::Dehydrate);
        assert_eq!(pin_action(PIN_UNPINNED,1,100,0,None),PinAction::None,"already online-only");
        assert_eq!(pin_action(PIN_UNPINNED,0,100,100,None),PinAction::SkipDirty,"never dehydrate local edits");
        assert_eq!(pin_action(PIN_UNPINNED,2,100,100,None),PinAction::SkipNotSynced,"wait for the sync engine to re-mark state 2");
        assert_eq!(pin_action(PIN_UNPINNED,1,0,0,None),PinAction::None);

        // Excluded and unspecified placeholders are left alone.
        assert_eq!(pin_action(PIN_EXCLUDED,1,100,100,None),PinAction::SkipExcluded);
        assert_eq!(pin_action(PIN_UNSPECIFIED,1,100,100,None),PinAction::None);
        assert_eq!(pin_action(PIN_UNSPECIFIED,1,100,0,None),PinAction::None);

        // Directory inheritance: a pinned folder hydrates unspecified children;
        // an unpinned folder only releases children explicitly marked INHERIT.
        assert_eq!(pin_action(PIN_UNSPECIFIED,1,100,0,Some(PIN_PINNED)),PinAction::Hydrate);
        assert_eq!(pin_action(PIN_INHERIT,1,100,0,Some(PIN_PINNED)),PinAction::Hydrate);
        assert_eq!(pin_action(PIN_INHERIT,1,100,100,Some(PIN_UNPINNED)),PinAction::Dehydrate);
        assert_eq!(pin_action(PIN_UNSPECIFIED,1,100,100,Some(PIN_UNPINNED)),PinAction::None,"freshly read file is not immediately re-dehydrated");
        assert_eq!(pin_action(PIN_PINNED,1,100,100,Some(PIN_UNPINNED)),PinAction::None,"explicit pin wins over an unpinned parent");
        assert_eq!(pin_action(PIN_UNPINNED,1,100,0,Some(PIN_PINNED)),PinAction::None,"explicit unpin wins over a pinned parent");
        assert_eq!(pin_action(PIN_UNSPECIFIED,1,100,100,Some(PIN_EXCLUDED)),PinAction::SkipExcluded);
    }

    #[test]
    fn closed_removal_generation_validation_rejects_malformed_inputs(){
        let valid="a".repeat(64);
        assert!(valid_machine_generation(&valid));
        assert!(valid_machine_generation(&"0123456789abcdef".repeat(4)));
        assert!(!valid_machine_generation(""));
        assert!(!valid_machine_generation(&"a".repeat(63)));
        assert!(!valid_machine_generation(&"a".repeat(65)));
        assert!(!valid_machine_generation(&"A".repeat(64)));
        assert!(!valid_machine_generation(&format!("{}g","a".repeat(63))));
        assert!(machine_uninstall_census_closed_removal("").is_err());
        assert!(machine_uninstall_census_closed_removal(&"A".repeat(64)).is_err());
        // Portable/non-ProgramFiles test binary must also be rejected for valid hex.
        assert!(machine_uninstall_census_closed_removal(&valid).is_err());
    }

    #[test]
    fn empty_local_directory_converts_to_in_sync_placeholder_even_when_open_for_delete_share() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        expose_placeholders()?;
        let fixture = sync_root_tempdir("cs-empty-dir-")?;
        let root = fixture.path().join("root");
        std::fs::create_dir(&root)?;
        let mut provider = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;

        // Simulate Explorer creating a root folder + nested empty folder
        // ("MoeTeam\\新建文件夹") while holding an Explorer-style handle.
        let team = root.join("MoeTeam");
        let empty = team.join("新建文件夹");
        std::fs::create_dir_all(&empty)?;

        let explorer_handle = std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&empty)?;

        let empty_key = file_id(&empty)?;
        let team_key = file_id(&team)?;
        mark_synced_directory(&empty, &empty_key)?;
        mark_synced_directory(&team, &team_key)?;
        drop(explorer_handle);

        // Both empty folder and parent root folder must now be Cloud Filter
        // placeholders marked CF_IN_SYNC_STATE_IN_SYNC (state == 1).
        for dir in [&empty, &team] {
            assert!(is_placeholder(dir), "directory should be converted to placeholder: {}", dir.display());
            let info = details(dir)?.expect("directory placeholder details");
            assert_eq!(info.identity, b"CloudSync.Directory.v1");
            assert_eq!(info.state, 1, "directory must be CF_IN_SYNC_STATE_IN_SYNC: {}", dir.display());
        }

        // Calling mark_synced_directory a second time on an already in-sync
        // directory is an idempotent no-op.
        mark_synced_directory(&empty, &empty_key)?;
        assert_eq!(details(&empty)?.unwrap().state, 1);

        // Clean up CFAPI registration before tempdir drop.
        provider.disconnect()?;
        drop(provider);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;
        Ok(())
    }

    #[test]
    fn explorer_icon_registration_auto_repairs_when_shell_sync_root_vanishes() -> Result<()> {
        extern "C" {
            fn cs_shell_unregister(root: *const u16) -> i32;
        }
        expose_placeholders()?;
        let fixture = sync_root_tempdir("cs-icon-repair-")?;
        let root = fixture.path().join("root");
        std::fs::create_dir(&root)?;
        let mut provider = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;

        let before = shell_query_sync_root(&root)?;
        assert!(before.registry_present && before.by_id_found && before.by_folder_found, "initial sync root should be Shell-registered: {before:?}");
        assert!(before.cf_owned, "cf_owned must be true initially: {before:?}");
        assert!(before.icon_resource_valid, "icon_resource_valid must be true initially: {before:?}");
        assert!(before.cf_provider_status.is_some(), "cf_provider_status must be readable initially: {before:?}");
        assert!(!before.shell_fqid.is_empty(), "shell_fqid must be projected initially: {before:?}");

        // Forced manual repair while connected (the explorer-icon-repair RPC path).
        let (rep_hr, rep_flags) = verify_and_repair_explorer_sync_root(&root, true);
        assert_eq!(rep_hr, 0, "forced repair while connected failed: 0x{:08X}", rep_hr as u32);
        assert_ne!(rep_flags, 0, "forced repair must report repaired flags");
        let after_force = shell_query_sync_root(&root)?;
        assert!(after_force.cf_owned && after_force.registry_present && after_force.by_id_found && after_force.by_folder_found && after_force.icon_resource_valid && !after_force.shell_fqid.is_empty(), "after forced repair must stay healthy: {after_force:?}");

        // Subsequent forced health check must report healthy (0).
        let mut outcome = -1i32;
        let mut detail = 0i32;
        assert_eq!(unsafe { cs_provider_explorer_health(provider.ptr, 1, &mut outcome, &mut detail) }, 0);
        assert_eq!(outcome, 0, "expected healthy (0) while connected, got outcome={outcome} detail=0x{:08X}", detail as u32);

        // Windows refuses StorageProviderSyncRootManager::Unregister while connected (0x8007017C).
        // Disconnect first, simulate vanished Shell registration, then verify reconnect auto-repairs it.
        provider.disconnect()?;
        drop(provider);
        let unreg_hr = unsafe { cs_shell_unregister(wide(&root).as_ptr()) };
        assert_eq!(unreg_hr, 0, "expected cs_shell_unregister after disconnect to succeed, got 0x{:08X}", unreg_hr as u32);
        // Windows 11 StorageProviderSyncRootManager::Unregister also removes CFAPI ownership once disconnected.
        let broken = shell_query_sync_root(&root)?;
        assert!(!broken.registry_present && !broken.by_id_found, "shell registration should be absent before reconnect repair: {broken:?}");

        let mut provider2 = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;
        let after = shell_query_sync_root(&root)?;
        assert!(after.registry_present && after.by_id_found && after.by_folder_found, "reconnect must restore full Shell registration: {after:?}");
        assert!(after.cf_owned, "cf_owned must be true after reconnect: {after:?}");
        assert!(after.icon_resource_valid, "icon_resource_valid must be true after reconnect: {after:?}");
        assert!(after.cf_provider_status.is_some(), "cf_provider_status must be readable after reconnect: {after:?}");
        assert!(!after.shell_fqid.is_empty(), "shell_fqid must be projected after reconnect: {after:?}");

        provider2.disconnect()?;
        drop(provider2);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;
        Ok(())
    }

    #[test]
    fn resident_synced_placeholder_lifecycle_badges_dehydration_and_revert() -> Result<()> {
        expose_placeholders()?;
        let fixture = sync_root_tempdir("cs-resident-life-")?;
        let root = fixture.path().join("root");
        let dir = root.join("Team").join("Compressed");
        std::fs::create_dir_all(&dir)?;
        let zstd_file = dir.join("BaseGrowth.vue");
        let pdf_file = dir.join("diagram.pdf");
        let zstd_bytes = b"<template><div>hello cloudsync resident zstd</div></template>\n";
        let pdf_bytes = b"%PDF-1.4\nsynthetic high-entropy skipped file payload\n";
        std::fs::write(&zstd_file, zstd_bytes)?;
        std::fs::write(&pdf_file, pdf_bytes)?;

        let mut provider = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;

        // Build exact Entry metadata for both files.
        let make_entry = |p: &Path, bytes: &[u8]| -> Result<Entry> {
            let m = std::fs::symlink_metadata(p)?;
            let modified = m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64;
            Ok(Entry {
                kind: "file".into(),
                hash: crate::model::digest(bytes),
                size: bytes.len() as u64,
                modified,
                file_key: file_id(p)?,
                ..Entry::default()
            })
        };
        let zstd_entry = make_entry(&zstd_file, zstd_bytes)?;
        let pdf_entry = make_entry(&pdf_file, pdf_bytes)?;

        // Before marking: plain files inside a SyncRoot MUST report pending.
        assert!(probe_pending_status(&zstd_file, false).is_pending(), "plain file must probe pending");
        assert!(probe_pending_status(&pdf_file, false).is_pending(), "plain pdf must probe pending");

        // Mark both as resident synced placeholders.
        assert!(mark_resident_synced(&zstd_file, &zstd_entry)?);
        assert!(mark_resident_synced(&pdf_file, &pdf_entry)?);
        assert!(is_resident_placeholder(&zstd_file));
        assert!(is_resident_placeholder(&pdf_file));
        // Real, fully resident Cloud Filter leaves still have reparse tags.
        // Generic ordinary upload admission refuses them; the specialized
        // path binds this owned root and consumes bytes without any recall.
        {
            use std::io::Read;
            assert!(crate::upload_source::StableUploadSource::open(&zstd_file).is_err());
            let source=crate::upload_source::StableUploadSource::open_qualified_resident_placeholder(&zstd_file,&root)?;
            assert_eq!(source.legacy_file_key(),file_id(&zstd_file)?);
            let mut reader=source.open_reader()?;let mut actual=Vec::new();reader.read_to_end(&mut actual)?;
            source.verify_unchanged()?;
            assert_eq!(actual,zstd_bytes);
        }
        assert_eq!(resident_placeholder_clean_hash(&zstd_file, zstd_entry.size)?.as_deref(), Some(zstd_entry.hash.as_str()));
        assert_eq!(details(&zstd_file)?.unwrap().state, 1, "resident placeholder must be CF_IN_SYNC_STATE_IN_SYNC");
        let initial_d = details(&zstd_file)?.unwrap();
        assert!(initial_d.identity.starts_with(RESIDENT_SYNCED_PREFIX_V2), "new resident placeholder must use CloudSync.Resident.v2:");
        assert_eq!(initial_d.pin, PIN_UNSPECIFIED, "resident placeholder must NOT auto-pin to Always keep on this device");
        assert_eq!(details(&pdf_file)?.unwrap().pin, PIN_UNSPECIFIED, "skipped pdf resident placeholder must NOT auto-pin");
        assert!(!probe_pending_status(&zstd_file, false).is_pending(), "resident synced file must not probe pending");
        assert!(!probe_pending_status(&pdf_file, false).is_pending(), "skipped pdf resident file must not probe pending");

        // Apply [><] compress badge to zstd file and assert it STAYS in-sync (no blue arrows!).
        let _ = shell_processor_badges(&zstd_file, crate::storage_transforms::BADGE_COMPRESS)?;
        assert_eq!(details(&zstd_file)?.unwrap().state, 1, "badge update must preserve CF_IN_SYNC_STATE_IN_SYNC");
        assert!(!probe_pending_status(&zstd_file, false).is_pending(), "badged zstd file must remain non-pending");

        // Simulate user clicking "Free up space" (PIN_UNPINNED): reconcile_pin_states
        // must refuse dehydration, keep bytes 100% intact, and reset pin to PIN_UNSPECIFIED (not PIN_PINNED)!
        let d = details(&zstd_file)?.unwrap();
        let unpin_hr = unsafe { cs_repin_resident(wide(&zstd_file).as_ptr(), d.identity.as_ptr(), d.identity.len() as u32) };
        assert_eq!(unpin_hr, 0);
        assert_eq!(std::fs::read(&zstd_file)?, zstd_bytes);
        let set_pin_hr = unsafe { cs_set_pin_state_exact(wide(&zstd_file).as_ptr(), d.identity.as_ptr(), d.identity.len() as u32, PIN_UNPINNED) };
        assert_eq!(set_pin_hr, 0);
        let stats = reconcile_pin_states(&root)?;
        assert_eq!(stats.dehydrated, 0, "resident placeholder must never dehydrate");
        assert_eq!(details(&zstd_file)?.unwrap().pin, PIN_UNSPECIFIED, "reconcile_pin_states must reset unpinned resident file to PIN_UNSPECIFIED");
        assert_eq!(std::fs::read(&zstd_file)?, zstd_bytes);

        // Explicit user PIN_PINNED on a v2 resident file must be preserved across mark_resident_synced & reconcile_pin_states!
        let pin_hr = unsafe { cs_set_pin_state_exact(wide(&zstd_file).as_ptr(), d.identity.as_ptr(), d.identity.len() as u32, PIN_PINNED) };
        assert_eq!(pin_hr, 0);
        assert!(mark_resident_synced(&zstd_file, &zstd_entry)?);
        let _ = reconcile_pin_states(&root)?;
        assert_eq!(details(&zstd_file)?.unwrap().pin, PIN_PINNED, "explicit user PIN_PINNED on v2 resident file must be preserved");
        // Reset back to UNSPECIFIED for the rest of the test.
        let _ = unsafe { cs_set_pin_state_exact(wide(&zstd_file).as_ptr(), d.identity.as_ptr(), d.identity.len() as u32, PIN_UNSPECIFIED) };

        // Simulate a legacy v1 auto-pinned resident placeholder and verify reconcile_pin_states migrates it to v2 + PIN_UNSPECIFIED!
        let mut legacy_v1 = Vec::with_capacity(RESIDENT_SYNCED_PREFIX_V1.len() + 64);
        legacy_v1.extend_from_slice(RESIDENT_SYNCED_PREFIX_V1);
        legacy_v1.extend_from_slice(pdf_entry.hash.as_bytes());
        let pdf_d = details(&pdf_file)?.unwrap();
        assert_eq!(unsafe { cs_reidentify(wide(&pdf_file).as_ptr(), pdf_d.identity.as_ptr(), pdf_d.identity.len() as u32, legacy_v1.as_ptr(), legacy_v1.len() as u32, pdf_entry.size) }, 0);
        assert_eq!(unsafe { cs_set_pin_state_exact(wide(&pdf_file).as_ptr(), legacy_v1.as_ptr(), legacy_v1.len() as u32, PIN_PINNED) }, 0);
        let _ = reconcile_pin_states(&root)?;
        let migrated = details(&pdf_file)?.unwrap();
        assert!(migrated.identity.starts_with(RESIDENT_SYNCED_PREFIX_V2), "legacy v1 resident file must migrate to v2");
        assert_eq!(migrated.pin, PIN_UNSPECIFIED, "legacy v1 auto-pinned resident file must relax to PIN_UNSPECIFIED");

        // Local edit flips IN_SYNC -> NOT_IN_SYNC and clears clean hash cache.
        let edited = b"<template><div>edited locally</div></template>\n";
        std::fs::write(&zstd_file, edited)?;
        assert!(resident_placeholder_clean_hash(&zstd_file, edited.len() as u64)?.is_none(), "edited resident placeholder must not return stale hash");
        {
            use std::io::Read;
            let source=crate::upload_source::StableUploadSource::open_qualified_resident_placeholder(&zstd_file,&root)?;
            let mut reader=source.open_reader()?;let mut actual=Vec::new();reader.read_to_end(&mut actual)?;
            source.verify_unchanged()?;
            assert_eq!(actual,edited);
        }
        let edited_entry = make_entry(&zstd_file, edited)?;
        assert!(mark_resident_synced(&zstd_file, &edited_entry)?);
        assert_eq!(resident_placeholder_clean_hash(&zstd_file, edited_entry.size)?.as_deref(), Some(edited_entry.hash.as_str()));

        // revert_resident_exact preserves exact bytes, file_key, and mtime!
        let before_rev = make_entry(&pdf_file, pdf_bytes)?;
        assert!(revert_resident_exact(&pdf_file, &before_rev)?);
        assert!(!is_placeholder(&pdf_file));
        let after_rev = make_entry(&pdf_file, pdf_bytes)?;
        assert_eq!(after_rev.file_key, before_rev.file_key);
        assert_eq!(after_rev.modified, before_rev.modified);
        assert_eq!(std::fs::read(&pdf_file)?, pdf_bytes);

        // Detach cleanly reverts remaining resident placeholder back to plain file.
        provider.disconnect()?;
        drop(provider);
        hydrate_tree(&root)?;
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;
        assert_eq!(std::fs::read(&zstd_file)?, edited);
        assert_eq!(std::fs::read(&pdf_file)?, pdf_bytes);
        Ok(())
    }

    #[test]
    fn resident_exclusion_outside_scope_and_pending_audit_auto_heal() -> Result<()> {
        expose_placeholders()?;
        let fixture = sync_root_tempdir("cs-pending-audit-")?;
        let root = fixture.path().join("root");
        let team = root.join("Team");
        let sub = team.join("Sub");
        std::fs::create_dir_all(&sub)?;
        let clean_file = sub.join("synced.vue");
        let dirty_file = sub.join("dirty.vue");
        let excluded_file = sub.join("excluded.txt");
        let clean_bytes = b"<template>synced</template>\n";
        let dirty_bytes = b"<template>dirty local edit</template>\n";
        let excluded_bytes = b"excluded content";
        std::fs::write(&clean_file, clean_bytes)?;
        std::fs::write(&dirty_file, dirty_bytes)?;
        std::fs::write(&excluded_file, excluded_bytes)?;

        let mut provider = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;

        // Build baseline entry for clean_file only (dirty_file is untracked!).
        let clean_meta = std::fs::symlink_metadata(&clean_file)?;
        let clean_entry = Entry {
            kind: "file".into(),
            hash: crate::model::digest(clean_bytes),
            size: clean_bytes.len() as u64,
            modified: clean_meta.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64,
            file_key: file_id(&clean_file)?,
            ..Entry::default()
        };

        // Mark excluded_file as resident synced with a [><] badge, then exclude it via audit!
        let ex_meta = std::fs::symlink_metadata(&excluded_file)?;
        let ex_entry = Entry {
            kind: "file".into(),
            hash: crate::model::digest(excluded_bytes),
            size: excluded_bytes.len() as u64,
            modified: ex_meta.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64,
            file_key: file_id(&excluded_file)?,
            ..Entry::default()
        };
        assert!(mark_resident_synced(&excluded_file, &ex_entry)?);
        let _ = shell_processor_badges(&excluded_file, crate::storage_transforms::BADGE_COMPRESS)?;

        // Audit with rules excluding excluded.txt:
        // - clean_file is plain but matches baseline -> healed to resident in-sync placeholder!
        // - dirty_file is untracked -> NOT marked in-sync, needs_resync == true!
        // - excluded_file -> processor badge stripped!
        let rules = crate::exclusions::Rules::parse("Team/Sub/excluded.txt\n")?;
        let mut sched = crate::cloud::PendingAuditScheduler::new();
        // Force pending check directly on sub and assert audit detects it unconditionally.
        assert!(probe_pending_status(&sub, false).is_pending());
        let outcome = audit_pending_generic(
            "test",
            &root,
            &rules,
            &mut sched,
            true,
            |rel| (rel == "Team/Sub/synced.vue").then(|| clean_entry.clone()),
            |_| crate::storage_transforms::BADGE_COMPRESS,
            |_| 0,
            |name, path, key| provider.directories.force_settle(name, path, key),
        );
        assert!(outcome.pending_detected, "audit must detect pending child subtree");
        assert!(outcome.healed_files >= 1, "clean baseline file must be healed to resident placeholder");
        assert!(is_resident_placeholder(&clean_file), "clean baseline file must be a resident placeholder after audit");
        assert!(outcome.needs_resync, "untracked dirty file must set needs_resync");
        assert!(!is_resident_placeholder(&dirty_file), "dirty file must NEVER be marked in-sync");

        // Verify kernel-excluded resident placeholder rejects processor badge updates.
        let d = details(&excluded_file)?.unwrap();
        assert_eq!(unsafe { cs_exclusion_pin(wide(&excluded_file).as_ptr(), d.identity.as_ptr(), d.identity.len() as u32, 1) }, 0);
        assert_eq!(details(&excluded_file)?.unwrap().pin, PIN_EXCLUDED);
        let _ = shell_processor_badges(&excluded_file, crate::storage_transforms::BADGE_COMPRESS)?;
        let props = shell_read_item_properties(&excluded_file)?;
        assert!(!props.custom_states.iter().any(|s| s.id == 9012), "excluded placeholder must never receive compress badge 9012");

        // Moving a resident placeholder outside selected scope converts it cleanly to CloudSync.Excluded.
        let outside_file = root.join("outside-resident.vue");
        std::fs::write(&outside_file, clean_bytes)?;
        let out_meta = std::fs::symlink_metadata(&outside_file)?;
        let out_entry = Entry {
            kind: "file".into(),
            hash: crate::model::digest(clean_bytes),
            size: clean_bytes.len() as u64,
            modified: out_meta.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64,
            file_key: file_id(&outside_file)?,
            ..Entry::default()
        };
        assert!(mark_resident_synced(&outside_file, &out_entry)?);
        let (vol, fid) = conflict_fid(&out_entry.file_key)?;
        let out_hr = unsafe { cs_mark_local_outside(wide(&root).as_ptr(), wide(&outside_file).as_ptr(), vol, fid) };
        assert_eq!(out_hr, 0, "cs_mark_local_outside must accept resident placeholder, got 0x{:08X}", out_hr as u32);
        let out_d = details(&outside_file)?.unwrap();
        assert_eq!(out_d.identity, EXCLUDED_ID);
        assert_eq!(out_d.pin, PIN_EXCLUDED);

        // Clean up CFAPI registration.
        provider.disconnect()?;
        drop(provider);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;
        Ok(())
    }

    #[test]
    fn shell_hydration_batch_free_download_always_keep_and_resident_guard() -> Result<()> {
        expose_placeholders()?;
        let fixture = sync_root_tempdir("cs-hydration-batch-")?;
        let root = fixture.path().join("root");
        let sub = root.join("Docs");
        std::fs::create_dir_all(&sub)?;
        let resident_file = sub.join("compressed.vue");
        let resident_bytes = b"<template>resident only</template>\n";
        std::fs::write(&resident_file, resident_bytes)?;
        let plain_file = sub.join("plain.txt");
        std::fs::write(&plain_file, b"plain unsynced")?;

        let mut provider = Provider::start(&root, "http://127.0.0.1:1".into(), "fixture-token-1234".into())?;
        let rm = std::fs::symlink_metadata(&resident_file)?;
        let r_entry = Entry {
            kind: "file".into(),
            hash: crate::model::digest(resident_bytes),
            size: resident_bytes.len() as u64,
            modified: rm.modified()?.duration_since(UNIX_EPOCH)?.as_nanos() as u64,
            file_key: file_id(&resident_file)?,
            ..Entry::default()
        };
        assert!(mark_resident_synced(&resident_file, &r_entry)?);
        assert_eq!(details(&resident_file)?.unwrap().pin, PIN_UNSPECIFIED);

        // Free up space on [resident_file, plain_file]: skips resident + non-placeholder cleanly!
        let free_rep = apply_shell_hydration_batch(&[resident_file.clone(), plain_file.clone()], ShellHydrationAction::FreeSpace);
        assert!(free_rep.ok);
        assert_eq!(free_rep.skipped_resident, 1);
        assert_eq!(free_rep.skipped_not_placeholder, 1);
        assert_eq!(std::fs::read(&resident_file)?, resident_bytes);

        // Download to device on resident file: already_ok, pin stays UNSPECIFIED!
        let dl_rep = apply_shell_hydration_batch(&[resident_file.clone()], ShellHydrationAction::DownloadToDevice);
        assert!(dl_rep.ok);
        assert_eq!(dl_rep.already_ok, 1);
        assert_eq!(details(&resident_file)?.unwrap().pin, PIN_UNSPECIFIED);

        // Always keep on device on resident file: sets PIN_PINNED explicitly!
        let pin_rep = apply_shell_hydration_batch(&[resident_file.clone()], ShellHydrationAction::AlwaysKeep);
        assert!(pin_rep.ok);
        assert_eq!(pin_rep.succeeded, 1);
        assert_eq!(details(&resident_file)?.unwrap().pin, PIN_PINNED);

        // Calling AlwaysKeep again reports already_ok.
        let pin_rep2 = apply_shell_hydration_batch(&[resident_file.clone()], ShellHydrationAction::AlwaysKeep);
        assert!(pin_rep2.ok);
        assert_eq!(pin_rep2.already_ok, 1);

        // Create a remote-only placeholder file (no bytes on disk) and verify FreeSpace reports already_ok.
        let remote_id = identity("Docs/remote.bin", &Entry {
            kind: "file".into(),
            hash: crate::model::digest(b"hello world"),
            size: 11,
            ..Entry::default()
        })?;
        assert_eq!(unsafe { cs_create(wide(&sub).as_ptr(), wide(Path::new("remote.bin")).as_ptr(), 11, remote_id.as_ptr(), remote_id.len() as u32) }, 0);
        let remote_file = sub.join("remote.bin");
        let rem_free = apply_shell_hydration_batch(&[remote_file.clone()], ShellHydrationAction::FreeSpace);
        assert!(rem_free.ok);
        assert_eq!(rem_free.already_ok, 1);

                provider.disconnect()?;
        drop(provider);
        let _ = std::fs::remove_file(&remote_file);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;
        Ok(())
    }

    #[test]
    fn work_dir_excluded_placeholder_preserves_workspace_open_verify_and_detach() -> Result<()> {
        expose_placeholders()?;
        let dir = sync_root_tempdir("cs-work-excluded-")?;
        let root_raw = dir.path().join("root");
        std::fs::create_dir_all(&root_raw)?;
        let root = std::fs::canonicalize(&root_raw)?;
        let state = root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        let w = crate::model::Workspace::open(&root, &state)?;
        let db = crate::index::Index::open(&state.join("index.db"), &root)?;
        let transient_tmp = w.work.join("publish-0123456789abcdef.tmp");
        let transient_stage = w.work.join("publish-0123456789abcdef");
        std::fs::write(&transient_tmp, b"staging-tmp")?;
        std::fs::write(&transient_stage, b"staging-body")?;

        let mut provider = Provider::start(&root, "http://127.0.0.1:9".into(), String::new())?;
        let excluded_items = [
            w.work.clone(),
            w.work.join("instance.lock"),
            state.clone(),
            state.join("instance.lock"),
            state.join(".cloudsync-index-v1"),
            state.join("index.db"),
        ];
        for p in &excluded_items {
            assert!(is_local_excluded_path(p), "expected local excluded placeholder: {}", p.display());
            let d = details(p)?.expect("placeholder details missing");
            assert_eq!(d.pin, PIN_EXCLUDED, "expected PIN_EXCLUDED on {}", p.display());
            assert!(!probe_pending_status(p, false).is_pending(), "expected non-pending on {}", p.display());
            let props = shell_read_item_properties(p)?;
            assert_eq!(props.sync_transfer_status.unwrap_or(0) & 0x127, 0x100, "expected STS_EXCLUDED on {}", p.display());
            assert!(props.custom_states.iter().any(|cs| cs.id == 9001), "expected custom state 9001 on {}", p.display());
        }
        assert!(!is_placeholder(&transient_tmp), "transient .tmp must remain plain file");
        assert!(!is_placeholder(&transient_stage), "transient publish-* stage must remain plain file");

        w.verify()?;
        let _ro = crate::index::Index::open_shared_readonly(&state.join("index.db"), &w)?;
        drop(_ro);
        let _shared = crate::model::Workspace::open_shared(&root, &state)?;
        drop(_shared);
        let _ = crate::managed_local_security::ordinary(&w.work, true)?;
        let _ = crate::managed_local_security::ordinary(&w.state, true)?;
        // Verify processor policy IPC/control accepts an owned local-excluded `.cloudsync-work\index`
        // (and returns processor_mask=3 for WPS transform backend) while still rejecting junctions.
        let cfg_dir = sync_root_tempdir("cs-work-excluded-cfg-")?;
        let wps_cfg = cfg_dir.path().join("wps-storage.json");
        std::fs::write(&wps_cfg, r#"{"backend":"wps","options":{}}"#)?;
        let snap = crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_get_with_storage(
            &root, &state, Some(&wps_cfg), None,
        )?;
        assert_eq!(snap["execution_scope"], "wps_storage_transforms");
        assert_eq!(snap["processor_mask"], 3);
        let junction_target = cfg_dir.path().join("junction-target");
        std::fs::create_dir_all(&junction_target)?;
        let junction_state = cfg_dir.path().join("junction-state");
        let _ = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction_state)
            .arg(&junction_target)
            .output()?;
        assert!(
            crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_get_with_storage(
                &root, &junction_state, Some(&wps_cfg), None,
            ).is_err(),
            "junction state directory must still be rejected"
        );
        let _ = std::fs::remove_dir(&junction_state);
        hide_local_directory(&w.work)?;

        // Active Workspace + Index open must still allow hydrate/revert/unregister cleanly.
        hydrate_tree(&root)?;
        provider.disconnect()?;
        drop(provider);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;

        // Reopen Workspace after detach to verify metadata and locks remained intact.
        drop(db);
        drop(w);
        let w2 = crate::model::Workspace::open(&root, &state)?;
        w2.verify()?;
        Ok(())
    }

// Proposed app-internal actual CFAPI test next to existing pin_reconcile_tests.
// No external WPS transport/account. Provider owns one ephemeral user root;
// raw receipt has synthetic identifiers and no real credentials.
#[test]
fn wps_legacy_receipt_actual_local_exclusion_import_and_stale_writer_hold()->Result<()>{
    use std::os::windows::fs::MetadataExt;
    use serde_json::json;
    expose_placeholders()?;
    let dir=sync_root_tempdir("cs-wps-legacy-excluded-")?;
    let raw_root=dir.path().join("root");std::fs::create_dir(&raw_root)?;
    let root=raw_root.canonicalize()?;
    let state=root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
    let w=crate::model::Workspace::open(&root,&state)?;
    let name="synthetic-legacy.bin";
    let (group,parent,size)=(1i64,0i64,20u64);
    let sha1="a".repeat(40);let old_sha256="b".repeat(64);
    let old_scope=json!({"group_id":group,"parent_id":parent,"name":name,"size":size,"sha1":sha1,"sha256":old_sha256});
    let key=blake3::hash(&serde_json::to_vec(&json!([group,parent,name,size,sha1,old_sha256]))?).to_hex().to_string();
    let leaf=format!("wps-block-session-{key}.unpublished-{}.json","c".repeat(32));
    let old_file=state.join(&leaf);
    let initial=json!({"schema":2,"sequence":0,"phase":"create-armed","observed_parts":0,"scope":old_scope});
    let created=json!({"schema":2,"sequence":1,"phase":"created","observed_parts":0,"session":{"key":"synthetic-key","store":"synthetic-store","upload_id":"synthetic-id"}});
    let raw=[format!("{initial}\n"),format!("{created}\n")].concat().into_bytes();
    std::fs::write(&old_file,&raw)?;
    let modern_name="synthetic-b3.bin";let modern_b3="d".repeat(64);
    let modern_leaf=wps365_sdk::client::block_journal_name(group,parent,modern_name,size,&sha1,&modern_b3)?;
    let modern_file=state.join(&modern_leaf);
    let modern_scope=json!({"group_id":group,"parent_id":parent,"name":modern_name,"size":size,"sha1":sha1,"blake3":modern_b3});
    let modern_initial=json!({"schema":2,"sequence":0,"phase":"create-armed","observed_parts":0,"scope":modern_scope});
    let modern_raw=[format!("{modern_initial}\n"),format!("{created}\n")].concat().into_bytes();
    std::fs::write(&modern_file,&modern_raw)?;
    let mut provider=Provider::start(&root,"http://127.0.0.1:9".into(),String::new())?;
    let exercise=(||->Result<()>{
        // A skipped or merely ordinary file is not a pass.
        exclude_internal_work_dir(&root);
        ensure!(is_local_excluded_path(&old_file)&&std::fs::symlink_metadata(&old_file)?.file_attributes()&0x400!=0,"legacy fixture did not acquire real local-excluded Cloud tag");
        let proof=crate::workspace_policy_state::owned_state_scope_supplier(&state)?.context("fixture actual scoped owner unavailable")?;
        let scope=cloudsync_workspace_state::LocalExcludedScope::new(&state,proof.as_ref())?;
        assert!(cloudsync_workspace_state::read_wps_legacy_artifact(&state,None,&leaf,16*1024*1024).is_err());
        let observed=cloudsync_workspace_state::read_wps_legacy_artifact(&state,Some(&scope),&leaf,16*1024*1024)?;
        assert_eq!(observed.raw,raw);
        ensure!(is_local_excluded_path(&modern_file)&&std::fs::symlink_metadata(&modern_file)?.file_attributes()&0x400!=0,"B3 legacy fixture did not acquire real local-excluded Cloud tag");
        let modern_observed=cloudsync_workspace_state::read_wps_legacy_artifact(&state,Some(&scope),&modern_leaf,16*1024*1024)?;
        assert_eq!(modern_observed.raw,modern_raw);
        let pinned=observed.anchor.clone();
        // SDK hidden scoped diagnostic executes ordinary migration gate, not network.
        wps365_sdk::client::require_clear_block_target_scoped(&state,&scope,group,parent,name)?;
        let c=cloudsync_workspace_state::open_existing_scoped(&state,&scope)?;
        let (namespace,publication,raw_read):(String,String,Vec<u8>)=c.query_row(
            "SELECT namespace,publication,raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!((namespace.as_str(),publication.as_str(),raw_read.as_slice()),("sha256","before_commit",raw.as_slice()));
        let modern_row:(String,String,Vec<u8>)=c.query_row("SELECT namespace,publication,raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&modern_leaf],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!((modern_row.0.as_str(),modern_row.1.as_str(),modern_row.2.as_slice()),("b3","before_commit",modern_raw.as_slice()));
        let native_id:String=c.query_row("SELECT file_id FROM wps_block_legacy_anchor WHERE leaf=?1",[&leaf],|r|r.get(0))?;
        assert_eq!(native_id,pinned.file_id);
        assert_eq!(cloudsync_workspace_state::observe_wps_legacy_artifact(&state,Some(&scope),&leaf)?,pinned);
        assert!(cloudsync_workspace_state::read_wps_legacy_artifact(&state,Some(&scope),"state.db",16*1024*1024).is_err());
        // Actual synthetic old writer modifies only owned fixture receipt;
        // the imported authoritative bytes must never be rewritten or replayed.
        let mut changed=raw.clone();changed.extend_from_slice(b"synthetic stale append\n");
        std::fs::write(&old_file,&changed)?;
        exclude_internal_work_dir(&root);
        ensure!(is_local_excluded_path(&old_file),"stale fixture lost actual local exclusion");
        assert!(wps365_sdk::client::require_clear_block_target_scoped(&state,&scope,group,parent,name).is_err());
        assert_eq!(std::fs::read(&old_file)?,changed);
        std::fs::write(&old_file,&raw)?;
        assert!(wps365_sdk::client::require_clear_block_target_scoped(&state,&scope,group,parent,name).is_err());
        let raw2:Vec<u8>=c.query_row("SELECT raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|r.get(0))?;
        assert_eq!(raw2,raw);
        let latched:i64=c.query_row("SELECT COUNT(*) FROM wps_block_legacy_hold",[],|r|r.get(0))?;
        assert!(latched>0);
        Ok(())
    })();
    // Always attempt to restore root registration state before reporting test.
    let hydrate=hydrate_tree(&root);
    let disconnect=provider.disconnect();drop(provider);
    let revert=revert_tree(&root,false);
    let plain=ensure_plain_tree(&root);
    let remove=unregister(&root);
    drop(w);
    exercise?;
    hydrate?;disconnect?;revert?;plain?;remove?;
    Ok(())
}

}
