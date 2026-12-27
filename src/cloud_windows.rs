use crate::model::{digest,Entry,Manifest,valid_path};
use crate::wps::{WpsClient,WpsIdentity};
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,sync::Arc, time::{Duration,UNIX_EPOCH}};
use reqwest::blocking::Client;
#[path="cloud_selection_scope.rs"]
mod selection_scope;
#[path="cloud_joint_publisher.rs"]
mod joint_publisher;
pub use joint_publisher::*;
#[path="machine_registration_witness.rs"]
mod machine_witness;
use machine_witness::MachineWitness;
type ReadRange=extern "C" fn(*mut c_void,*const u8,u32,i64,*mut u8,u32)->i32;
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
    fn cs_keep_local(p:*const u16)->i32;
    fn cs_local_data_available(p:*const u16)->i32;
    fn cs_cache_policy(p:*const u16,id:*const u8,len:u32,exclude:i32)->i32;
    fn cs_exclusion_pin(p:*const u16,id:*const u8,len:u32,exclude:i32)->i32;
    fn cs_provider_status(p:*mut c_void,status:i32)->i32;
    fn cs_notify_sync_result(p:*const u16)->i32;
    fn cs_shell_transfer_progress(p:*const u16,completed:u64,total:u64,active:i32)->i32;
    fn cs_report_hydration_progress(completed:u64,total_hint:u64);
    fn cs_shell_sync_status(p:*const u16,state:i32)->i32;
    fn cs_shell_read_sync_flags(p:*const u16,value:*mut u32)->i32;
    fn cs_shell_read_transfer_progress(p:*const u16,completed:*mut u64,total:*mut u64,active:*mut i32)->i32;
    fn cs_shell_registered(p:*const u16)->i32;
    fn cs_shell_notification_stats(item_updates:*mut u64,dir_refreshes:*mut u64,reset:i32)->i32;
    fn cs_shell_query_sync_root(root:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_shell_read_item_properties(p:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_shell_joint_schema_qualified(root:*const u16)->i32;
    fn cs_shell_publish_joint_vector(root:*const u16,path:*const u16,root_volume:u64,root_file:u64,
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
    fn cs_shell_publish_native_selection_scope(root:*const u16,path:*const u16,root_volume:u64,root_file:u64,volume:u64,file:u64,
        identity:*const u8,len:u32,exclude:i32,current:extern "C" fn(*mut c_void)->i32,context:*mut c_void)->i32;
    fn cs_reidentify(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:u64)->i32;
    fn cs_connect(p:*const u16,read:ReadRange,user:*mut c_void,reject_initial:i32,wps_scope_capability:i32,out:*mut *mut c_void)->i32;
    fn cs_set_pause_hydration_reject(p:*mut c_void,reject:i32)->i32;
    fn cs_begin_disconnect(p:*mut c_void)->i32;
    fn cs_disconnect(p:*mut c_void,terminal:i32)->i32;
    fn cs_unregister(p:*const u16)->i32;
    fn cs_root_owned(p:*const u16)->i32;
    fn cs_check_local_revert(p:*const u16)->i32;
    fn cs_revert(p:*const u16,allow_hydration:i32)->i32;
    fn cs_create(dir:*const u16,name:*const u16,size:i64,id:*const u8,len:u32)->i32;
    fn cs_create_version(dir:*const u16,name:*const u16,size:i64,modified:u64,id:*const u8,len:u32)->i32;
    fn cs_replace(p:*const u16,old:*const u8,oldlen:u32,id:*const u8,len:u32,size:i64,remove:i32)->i32;
    fn cs_mark(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
}
#[derive(Serialize,Deserialize)]
struct Identity{provider:String,path:String,entry:Entry}
fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
fn hr(v:i32)->Result<i32>{ensure!(v>=0,"Cloud Filter HRESULT 0x{:08X}",v as u32);Ok(v)}
pub fn expose_placeholders()->Result<()>{hr(unsafe{cs_expose_placeholders()})?;Ok(())}
pub(crate) fn hide_local_directory(p:&Path)->Result<()>{
    hr(unsafe{cs_hide_local_directory(wide(p).as_ptr())})?;Ok(())
}
fn validate_cloud_volume(root:&Path)->Result<()>{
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
const EXCLUDED_ID:&[u8]=b"CloudSync.Excluded";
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
/// Local thumbnail generation is allowed only when opening data cannot fetch
/// cloud content. Metadata and Cloud Filter info are read without hydration.
pub fn local_thumbnail_available(p:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_local_data_available(wide(p).as_ptr())})?==0)
}
pub fn placeholder_is_pinned(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==1))}
pub fn explorer_registered(p:&Path)->Result<bool>{Ok(hr(unsafe{cs_shell_registered(wide(p).as_ptr())})?==0)}
pub fn placeholder_is_excluded(p:&Path)->Result<Option<bool>>{Ok(details(p)?.map(|d|d.pin==3))}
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
pub fn shell_transfer_progress(p:&Path,completed:u64,total:u64,active:bool)->Result<()>{
    hr(unsafe{cs_shell_transfer_progress(wide(p).as_ptr(),completed,total,i32::from(active))})?;Ok(())
}
pub fn shell_sync_status(p:&Path,state:crate::cloud::ShellSyncState){
    shell_feedback_status(p,crate::cloud::ShellFeedbackState::Legacy(state));
}
pub(super) fn shell_feedback_status(p:&Path,state:crate::cloud::ShellFeedbackState){
    let result=unsafe{cs_shell_sync_status(wide(p).as_ptr(),state.native_code())};
    if shell_feedback_first_failure(result,&SHELL_STATUS_FAILURE_REPORTED){
        use std::io::Write;
        let _=writeln!(std::io::stderr().lock(),"Explorer status update failed; display feedback only.");
    }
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
    pub by_id_found:bool,
    pub by_id_hr:u32,
    pub by_id_id:String,
    pub by_id_path:String,
    pub by_id_display_name:String,
    pub by_id_icon_resource:String,
    pub by_id_version:String,
    pub by_id_property_ids:Vec<i32>,
    pub by_folder_found:bool,
    pub by_folder_hr:u32,
    pub by_folder_id:String,
    pub by_folder_path:String,
    pub by_folder_property_ids:Vec<i32>,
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
pub fn shell_read_item_properties(p:&Path)->Result<ShellItemProperties>{
    let w=wide(p);
    let mut buf=vec![0u8;65536];
    let mut written=0u32;
    hr(unsafe{cs_shell_read_item_properties(w.as_ptr(),buf.as_mut_ptr(),buf.len() as u32,&mut written)})?;
    buf.truncate(written as usize);
    Ok(serde_json::from_slice(&buf)?)
}
pub fn shell_joint_schema_qualified(root:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_shell_joint_schema_qualified(wide(root).as_ptr())})?==0)
}
/// Synchronous checked FFI used only with a live typed item, durable attempt,
/// and current owner callback. No borrowed Rust state survives this call.
pub(crate) fn shell_publish_joint_checked_file(root:&Path,path:&Path,r:(u64,u64),item:&JointNativePlaceholder,
    resources:&[(u8,u16)],current:&dyn Fn()->bool)->Result<()>{
    extern "C"{fn cs_shell_publish_joint_vector_checked(root:*const u16,path:*const u16,root_volume:u64,root_file:u64,
        volume:u64,file:u64,expected:*const u8,expected_len:u32,expected_excluded:i32,resolved_prior:i32,
        prop_ids:*const u8,icon_ids:*const u16,count:u32,current:extern "C" fn(*mut c_void)->i32,context:*mut c_void)->i32;}
    extern "C" fn verify(context:*mut c_void)->i32{
        if context.is_null(){return 0}
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let callback=unsafe{&*context.cast::<&dyn Fn()->bool>()};i32::from(callback())
        })).unwrap_or(0)
    }
    ensure!(!resources.is_empty()&&resources.len()<=6&&current(),"current checked full vector required");
    let prop_ids:Vec<u8>=resources.iter().map(|(p,_)|*p).collect();
    let icons:Vec<u16>=resources.iter().map(|(_,i)|*i).collect();
    let context=(&current as *const &dyn Fn()->bool).cast_mut().cast::<c_void>();
    let code=hr(unsafe{cs_shell_publish_joint_vector_checked(wide(root).as_ptr(),wide(path).as_ptr(),r.0,r.1,
        item.physical.0,item.physical.1,item.identity.as_ptr(),item.identity.len() as u32,i32::from(item.excluded),0,
        prop_ids.as_ptr(),icons.as_ptr(),resources.len() as u32,verify,context)})?;
    ensure!(code==0&&current(),"checked full vector qualification declined or current state changed");Ok(())
}
pub fn shell_publish_joint_vector(root:&Path,path:&Path,root_volume:u64,root_file:u64,volume:u64,file:u64,is_directory:bool,resources:&[(u8,u16)])->Result<()>{
    ensure!(!resources.is_empty()&&resources.len()<=6,"joint custom property count out of bounds");
    let prop_ids:Vec<u8>=resources.iter().map(|(p,_)|*p).collect();
    let icon_ids:Vec<u16>=resources.iter().map(|(_,i)|*i).collect();
    let code=hr(unsafe{cs_shell_publish_joint_vector(
        wide(root).as_ptr(),wide(path).as_ptr(),root_volume,root_file,volume,file,i32::from(is_directory),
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
    fn walk(dir:&Path,incoming:Option<i32>,stats:&mut PinReconcileStats){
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
                walk(&p,next,stats);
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
            match pin_action(d.pin,d.state,d.size,d.on_disk,incoming){
                PinAction::None=>{}
                PinAction::SkipDirty=>stats.skipped_dirty=stats.skipped_dirty.saturating_add(1),
                PinAction::SkipNotSynced=>stats.skipped_not_synced=stats.skipped_not_synced.saturating_add(1),
                PinAction::SkipExcluded=>stats.skipped_excluded=stats.skipped_excluded.saturating_add(1),
                PinAction::Hydrate=>{
                    if let Err(error)=validate_identity(&d.identity).and_then(|_|keep_local(&p)){
                        stats.note_error(format!("hydrate pinned {}: {error:#}",p.display()));
                    }else{stats.hydrated=stats.hydrated.saturating_add(1);}
                }
                PinAction::Dehydrate=>{
                    let result=validate_identity(&d.identity).and_then(|_|{
                        let status=hr(unsafe{cs_cache_policy(wide(&p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,2)});
                        status.map(|_|())
                    });
                    if let Err(error)=result{stats.note_error(format!("dehydrate unpinned {}: {error:#}",p.display()));}
                    else{stats.dehydrated=stats.dehydrated.saturating_add(1);}
                }
            }
        }
    }
    let root_meta=std::fs::symlink_metadata(root)?;
    if !root_meta.is_dir(){anyhow::bail!("Cloud Filter sync root is not a directory: {}",root.display());}
    let inherited=dir_intent(root_meta.file_attributes(),None);
    walk(root,inherited,&mut stats);
    Ok(stats)
}
/// Pin a CloudSync file and make its complete data available locally.
pub fn keep_local(p:&Path)->Result<()>{
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("not a Cloud Filter file"))?;
    validate_identity(&d.identity)?;
    ensure!(hr(unsafe{cs_keep_local(wide(p).as_ptr())})?==0,"placeholder changed");
    Ok(())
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
    if parse(b).is_ok(){return Ok(())}
    if parse_restic(b).is_ok(){return Ok(())}
    parse_wps(b).map(|_|())
}
pub fn restic_placeholder(p:&Path)->Result<Option<super::ResticInfo>>{
    if !is_placeholder(p){return Ok(None)}
    let d=details(p)?.ok_or_else(||anyhow::anyhow!("placeholder disappeared"))?;
    if d.identity==EXCLUDED_ID{return Ok(None)}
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
    if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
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
    if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
    let Ok(id)=parse_wps(&d.identity) else{return Ok(None);};
    let clean=d.size==id.size&&(d.state==1||d.state==2&&!name.is_empty()&&name!=id.path);
    Ok(clean.then_some(id))
}
pub fn placeholder_at(p:&Path,name:&str)->Result<Option<Entry>>{
    if !is_placeholder(p){return Ok(None);}
    if let Some(d)=details(p)?{
        if d.pin==3||d.identity==EXCLUDED_ID{return Ok(None);}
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
fn arm_machine_witness(root:&Path)->Result<Option<MachineWitness>>{
    let Some((base,sid))=machine_context().context("CF provider stage: machine witness context")?else{return Ok(None)};
    let owned=owned_root(root).context("CF provider stage: initial owned-root query")?;
    if !owned{crate::managed_local_security::ordinary(root,true)?;}
    Ok(Some(MachineWitness::arm(&base,&sid,root,owned,admit_fresh_machine_root)
        .context("CF provider stage: arm machine witness")?))
}
fn begin_machine_terminal(root:&Path,registration_present:bool)->Result<Option<MachineWitness>>{
    let Some((base,sid))=machine_context()?else{return Ok(None)};
    Ok(Some(MachineWitness::terminal_begin(&base,&sid,root,registration_present)?))
}
/// Borrowed proof of the active real machine-owned CF root. A provider cannot
/// be disconnected while this borrow exists. The lifetime is deliberately
/// not a logical item, policy grant, genesis receipt, or status publisher.
pub(crate) struct JointRootLease<'a>{
    root:std::path::PathBuf,identity:(u64,u64),witness:&'a MachineWitness,active:&'a bool,
}
/// Read-only observation, not an owner/item grant or a retained file handle.
/// The actual native publisher must separately check the raw identity, root
/// relationship and physical identity while its own handles are held.
pub(crate) struct JointNativePlaceholder{
    pub physical:(u64,u64),pub entry:Entry,pub identity:Vec<u8>,pub excluded:bool,pub in_sync:bool,
}
impl<'a> JointRootLease<'a>{
    fn acquire(root:&Path,witness:Option<&'a MachineWitness>,active:&'a bool)->Option<Self>{
        if !*active{return None}
        let witness=witness?;
        let root=root.canonicalize().ok()?;
        let identity=split_file_identity(&root)?;
        let lease=Self{root,identity,witness,active};
        lease.current_identity().map(|_|lease)
    }
    /// Only an actual current Native file identity on this exact relative path.
    /// Refuse ordinary files and local exclusion markers: neither is freshly
    /// created/genesis proof, and a foreign placeholder cannot be a source.
    pub(crate) fn native_placeholder(&self,path:&Path,relative:&str)->Option<JointNativePlaceholder>{
        use std::os::windows::fs::MetadataExt;
        let root_id=self.current_identity()?;
        if !valid_path(relative)||!selection_scope::scope_path_valid(&self.root,path)||
            path.strip_prefix(&self.root).ok()?.to_str()?.replace('\\',"/")!=relative{return None}
        // A nested reparse directory is not a qualified ordinary ancestor.
        // Conservatively decline it instead of opening an unknown target.
        let mut parents=Vec::new();
        let mut parent=path.parent()?;
        while parent!=self.root{
            let meta=std::fs::symlink_metadata(parent).ok()?;
            if !meta.is_dir()||meta.file_type().is_symlink()||meta.file_attributes()&0x400!=0{return None}
            let id=split_file_identity(parent)?;
            if id.0!=root_id.0{return None}
            parents.push((parent.to_path_buf(),id));
            parent=parent.parent()?;
        }
        let physical=split_file_identity(path)?;
        if physical.0!=root_id.0{return None}
        let meta=std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file()||meta.file_type().is_symlink()||!is_placeholder(path){return None}
        let first=details(path).ok()??;
        let id=parse(&first.identity).ok()?;
        if id.path!=relative||id.entry.size!=first.size||
            !matches!(first.state,0|1)||!matches!(first.pin,0..=4){return None}
        let second=details(path).ok()??;
        if second.identity!=first.identity||second.state!=first.state||
            second.size!=first.size||second.pin!=first.pin||
            split_file_identity(path)!=Some(physical)||self.current_identity()!=Some(root_id){return None}
        for (parent,id) in parents{
            let meta=std::fs::symlink_metadata(&parent).ok()?;
            if !meta.is_dir()||meta.file_type().is_symlink()||meta.file_attributes()&0x400!=0||
                split_file_identity(&parent)!=Some(id){return None}
        }
        Some(JointNativePlaceholder{physical,entry:id.entry,identity:first.identity,
            excluded:first.pin==PIN_EXCLUDED,in_sync:first.state==1})
    }
    /// Hold actual ordinary directory names from the leaf back to this live
    /// CF root. Unlike a placeholder, an indexed directory has no raw remote
    /// identity. This proves only its exact local physical identity.
    pub(crate) fn ordinary_directory(&self,path:&Path,relative:&str)->Option<JointDirectoryHold<'_>>{
        if !valid_path(relative)||!selection_scope::scope_path_valid(&self.root,path)||
            path.strip_prefix(&self.root).ok()?.to_str()?.replace('\\',"/")!=relative{return None}
        let root=self.current_identity()?;let mut names=Vec::new();let mut cursor=path;
        while cursor!=self.root{
            if names.len()>=32{return None}
            names.push(cursor.to_path_buf());cursor=cursor.parent()?;
        }
        names.reverse();let mut ancestors=Vec::new();
        for name in names{
            let held=crate::model::ordinary_directory_lease(&name).ok()?;
            let physical=split_file_identity(&name)?;
            let (volume,file)=crate::model::ordinary_handle_identity(&held,true).ok()?.split_once(':')
                .and_then(|(v,f)|Some((u64::from_str_radix(v,16).ok()?,u64::from_str_radix(f,16).ok()?)))?;
            if physical!=(volume,file)||volume!=root.0{return None}
            ancestors.push((name,held,physical));
        }
        let hold=JointDirectoryHold{lease:self,names:JointDirectoryNames{root,ancestors}};hold.current_identity().map(|_|hold)
    }
    pub(crate) fn root(&self)->&Path{&self.root}
    pub(crate) fn current_identity(&self)->Option<(u64,u64)>{
        let current=||*self.active&&self.witness.matches_active_root(&self.root)
            &&split_file_identity(&self.root)==Some(self.identity);
        if !current()||owned_root(&self.root).ok()!=Some(true)
            ||shell_joint_schema_qualified(&self.root).ok()!=Some(true)||!current(){
            return None
        }
        Some(self.identity)
    }
}

/// Exact ordinary directory path retained against delete/rename; not a
/// processor-policy grant or a remote object identity.
pub(crate) struct JointDirectoryNames{
    root:(u64,u64),ancestors:Vec<(std::path::PathBuf,std::fs::File,(u64,u64))>,
}
pub(crate) struct JointDirectoryHold<'a>{
    lease:&'a JointRootLease<'a>,names:JointDirectoryNames,
}
impl JointDirectoryHold<'_>{
    pub(crate) fn current_identity(&self)->Option<(u64,u64)>{self.names.current_under(self.lease)}
    pub(crate) fn into_names(self)->JointDirectoryNames{self.names}
}
impl JointDirectoryNames{
    pub(crate) fn current_under(&self,lease:&JointRootLease<'_>)->Option<(u64,u64)>{
        if lease.current_identity()!=Some(self.root){return None}
        for(name,held,physical) in &self.ancestors{
            if !name.starts_with(lease.root())||name==lease.root(){return None}
            let id=crate::model::ordinary_handle_identity(held,true).ok()?;
            let (v,f)=id.split_once(':')?;
            if (u64::from_str_radix(v,16).ok()?,u64::from_str_radix(f,16).ok()?)!=*physical||
                split_file_identity(name)!=Some(*physical){return None}
            crate::managed_local_security::ordinary(name,true).ok()?;
        }
        if lease.current_identity()!=Some(self.root){return None}
        Some(self.ancestors.last()?.2)
    }
}
pub struct Provider{ptr:*mut c_void,_net:Option<Box<Network>>,_machine_witness:Option<Arc<MachineWitness>>,joint_root_active:bool,
    selection_scope:Option<selection_scope::ScopeQueue>,selection_root:Option<(u64,u64)>}
impl Provider{
    pub fn start(root:&Path,endpoint:String,token:String)->Result<Self>{
        Self::start_with_pause_hydration(root,endpoint,token,false)
    }
    pub fn start_with_pause_hydration(root:&Path,endpoint:String,token:String,reject_initial:bool)->Result<Self>{
        Self::start_with_options(root,endpoint,token,reject_initial,false)
    }
    pub fn start_with_options(root:&Path,endpoint:String,token:String,reject_initial:bool,joint_schema:bool)->Result<Self>{
        Self::start_with_scope_options(root,endpoint,token,reject_initial,joint_schema,false)
    }
    /// The real Native client may request ID1-only on a new regular root;
    /// legacy external callers and existing registrations are unchanged.
    pub(crate) fn start_native_client(root:&Path,endpoint:String,token:String,reject_initial:bool,joint_schema:bool)->Result<Self>{
        Self::start_with_scope_options(root,endpoint,token,reject_initial,joint_schema,true)
    }
    fn start_with_scope_options(root:&Path,endpoint:String,token:String,reject_initial:bool,joint_schema:bool,native_selection:bool)->Result<Self>{
        validate_cloud_volume(root).context("CF provider stage: native volume")?;
        expose_placeholders().context("CF provider stage: native expose placeholders")?;
        let mut net=Box::new(Network{root:root.to_path_buf(),endpoint,token,http:Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(45)).redirect(reqwest::redirect::Policy::none()).build()?});
        let mut ptr=std::ptr::null_mut();
        let machine_witness=arm_machine_witness(root)?.map(Arc::new);
        let cap=if joint_schema{2}else if native_selection{1}else{0};
        let code=hr(unsafe{cs_connect(wide(root).as_ptr(),read_range,(&mut *net as *mut Network).cast(),i32::from(reject_initial),cap,&mut ptr)}).context("CF provider stage: native connect")?;
        let joint_root_active=joint_schema&&code==0&&!ptr.is_null();
        let (selection_scope,selection_root)=if native_selection&&code==0&&!ptr.is_null()&&machine_witness.is_some(){
            // Qualification checks the actual schema, not the requested cap.
            // Existing ID1-only roots retain their scope even if joint was
            // later requested; actual ID1..6 never accepts a partial vector.
            start_selection_scope(root,machine_witness.clone(),true)
        }else{(None,None)};
        Ok(Self{ptr,_net:Some(net),_machine_witness:machine_witness,joint_root_active,selection_scope,selection_root})
    }
    pub(crate) fn joint_root_lease(&self,root:&Path)->Option<JointRootLease<'_>>{
        JointRootLease::acquire(root,self._machine_witness.as_deref(),&self.joint_root_active)
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
    /// Applies only to new Cloud Filter hydrate requests, never local resident bytes.
    pub fn set_pause_hydration_reject(&self,reject:bool)->Result<()>{
        hr(unsafe{cs_set_pause_hydration_reject(self.ptr,i32::from(reject))})?;Ok(())
    }
    pub fn service_policy(&self,w:&crate::model::Workspace,scan:&crate::observer::Scan,rules:&crate::exclusions::Rules,db:&crate::index::Index)->Result<()>{
        use crate::observer::Scan;
        use std::os::windows::fs::MetadataExt;
        use anyhow::Context;
        w.verify()?;
        let epoch=self.selection_scope.as_ref().and_then(|q|{
            match serde_json::to_vec(rules){
                Ok(v) if v.len()<=1024*1024=>q.snapshot(*blake3::hash(&v).as_bytes()),
                _=>{let _=q.close(Duration::from_millis(0));None}
            }
        });
        let full=matches!(scan,Scan::Full(_));
        let scope_scan=std::cell::RefCell::new(if full{self.selection_scope.as_ref().zip(epoch).and_then(|(q,e)|q.scan(e))}else{None});
        let offer_scope=|path:&Path,relative:&str,expected:&[u8],excluded:bool,before:Option<(u64,u64)>|{
            let (Some(q),Some(e),Some((rv,rf)),Some((volume,file_id)))=(self.selection_scope.as_ref(),epoch,self.selection_root,before) else{return};
            if expected.is_empty()||expected==EXCLUDED_ID||!selection_scope::scope_path_valid(&w.root,path)||
                split_file_identity(&w.root)!=Some((rv,rf))||split_file_identity(path)!=Some((volume,file_id)){return}
            let mut scan=scope_scan.borrow_mut();
            if full&&!scan.as_ref().is_some_and(|s|s.wants_path(path)){return}
            let Ok(Some(d))=details(path) else{return};let Ok(id)=parse(&d.identity) else{return};
            if id.entry.kind!="file"||id.path!=relative||id.entry.size!=d.size||d.identity!=expected||
                (d.pin==PIN_EXCLUDED)!=excluded||split_file_identity(path)!=Some((volume,file_id)){return}
            let witness=selection_scope::Witness{root:w.root.clone(),path:path.to_owned(),root_volume:rv,root_file:rf,volume,file_id,identity:d.identity,excluded};
            if let Some(scan)=scan.as_mut(){scan.offer(witness);}else if !full{let _=q.enqueue(e,witness);}
        };
        let apply=|path:&Path|->Result<()>{
            let name=path.strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            if !valid_path(&name){return Ok(());}
            let m=match std::fs::symlink_metadata(path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
            if m.file_type().is_symlink(){return Ok(());}
            let Some(exclude)=provider_scan_disposition(rules.scope(&name),m.is_dir()).apply_exclusion else{return Ok(());};
            let attrs=m.file_attributes();
            if !exclude&&attrs&(SPECIAL_ATTRS|0x80000|0x100000)==0{return Ok(());}
            let (identity,scope_before)=if is_placeholder(path){
                let d=details(path)?.context("placeholder changed")?;
                if d.identity!=EXCLUDED_ID{parse(&d.identity)?;}
                let before=if epoch.is_some()&&!m.is_dir()&&d.identity!=EXCLUDED_ID{split_file_identity(path)}else{None};
                if !exclude&&(d.pin==3||d.identity==EXCLUDED_ID)&&!m.is_dir(){crate::clientdb::queue_remark(db,&name)?;}
                if !exclude&&d.pin==2&&!m.is_dir()&&d.identity!=EXCLUDED_ID&&d.on_disk>0{crate::clientdb::queue_cache(db,&name)?;}
                if !exclude&&d.pin!=3&&d.identity!=EXCLUDED_ID&&d.pin!=1&&d.pin!=2{offer_scope(path,&name,&d.identity,false,before);return Ok(()); }
                (d.identity,before)
            }else{
                if !exclude||attrs&SPECIAL_ATTRS!=0{return Ok(());}
                (Vec::new(),None)
            };
            let result=hr(unsafe{cs_cache_policy(wide(path).as_ptr(),identity.as_ptr(),identity.len() as u32,i32::from(exclude))})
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
            offer_scope(path,&name,&identity,exclude,scope_before);
            shell_feedback_status(path,if exclude{crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Excluded)}else{crate::cloud::ShellFeedbackState::Included});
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
            Scan::Full(_)=>walk(&w.root,1)?,
            Scan::Paths(paths)=>for (name,_) in paths{
                let p=w.path(name)?;
                if p.is_dir(){walk(&p,0)?;}else{apply(&p)?;}
            },
            Scan::Unchanged=>{}
        }
        if let (Some(q),Some(scan))=(&self.selection_scope,scope_scan.into_inner()){
            if !q.admit_scan(scan){eprintln!("Explorer Native selection scope scan deferred; synchronization unaffected.");}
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
                if local.pin!=2||local.identity==EXCLUDED_ID||local.on_disk==0{d::finish_cache(db,&name)?;continue;}
                let id=parse(&local.identity)?;
                let remote=d::entry(&db.db,1,&name)?;
                if local.state!=1||!remote.same(&id.entry)||remote.object_id!=id.entry.object_id{
                    // The last local copy may be newer than the server's restored history.
                    continue;
                }
                hr(unsafe{cs_cache_policy(wide(&p).as_ptr(),local.identity.as_ptr(),local.identity.len() as u32,2)})?;
                d::finish_cache(db,&name)?;
            }
        }
        Ok(())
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
                let r=hr(unsafe{cs_replace(wide(&target).as_ptr(),old_id.as_ptr(),old_id.len() as u32,b.as_ptr(),b.len() as u32,i64::try_from(e.size)?,i32::from(!e.exists()))})?;
                return Ok(r==0);
            }
        }
        Ok(false)
    }
    pub fn mark(&self,root:&Path,p:&str,e:&Entry)->Result<()>{
        let target=root.join(p);let b=identity(p,e)?;
        if is_placeholder(&target){
            if let Some(d)=details(&target)?{
                let existing=parse(&d.identity)?;
                if d.size==e.size&&existing.entry.same(e)&&d.state!=0{
                    if d.state==1&&d.identity==b{return Ok(());}
                    if d.state==1||existing.path!=p{
                        ensure!(hr(unsafe{cs_reidentify(wide(&target).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,b.as_ptr(),b.len() as u32,e.size)})?==0,"placeholder changed before identity update");
                        return Ok(());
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
        self.joint_root_active=false; // Revoke before attempting disconnect, even on refusal.
        if let Some(queue)=self.selection_scope.take(){
            // Retain queue admission guard through actual worker terminal.
            // Best effort UI feedback must never block CF teardown indefinitely.
            hr(unsafe{cs_begin_disconnect(self.ptr)})?;
            let drain=queue.close(Duration::from_millis(250));
            if drain!=selection_scope::Drain::Completed{eprintln!("Explorer Native selection scope feedback incomplete at disconnect.");}
        }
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
                if !m.is_dir(){
                    let (identity,_)=query(&p)?.context("placeholder disappeared")?;
                    validate_identity(&identity).context("foreign placeholder identity")?;
                    // Complete hydration before attempting to acquire the
                    // exclusive handle used for reverting the placeholder.
                    if hydrate{keep_local(&p).with_context(||format!("hydrate {}",p.display()))?;}
                }
                if !hydrate&&!revert{
                    let status=hr(unsafe{cs_check_local_revert(wide(&p).as_ptr())})
                        .with_context(||format!("cannot revert locally: {}. Download all files, close open files and check write access before uninstalling",p.display()))?;
                    ensure!(status==0,"placeholder changed during preflight: {}",p.display());
                }
                if revert{
                    hr(unsafe{cs_revert(wide(&p).as_ptr(),0)})
                        .with_context(||format!("could not keep {} locally; keep CloudSync installed and reconnect to the server",p.display()))?;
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
extern "C" fn read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let r=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid Cloud Filter request");
        let net=unsafe{&*(ctx as *const Network)};
        let id=parse(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let out=unsafe{std::slice::from_raw_parts_mut(data,len as usize)};
        let start=offset as u64;let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        let total=id.entry.size;
        ensure!(end<=total,"range out of bounds");
        let target=id.path.split('/').filter(|s|!s.is_empty()).fold(net.root.clone(),|acc,seg|acc.join(seg));
        let ancestors=ancestor_dirs_to_root(&target,&net.root);
        struct HydrationProgressClear<'a>{target:&'a Path,ancestors:&'a [std::path::PathBuf],total:u64,armed:bool}
        impl Drop for HydrationProgressClear<'_>{
            fn drop(&mut self){
                if self.armed&&self.total>0{
                    let _=shell_transfer_progress(self.target,self.total,self.total,false);
                    for dir in self.ancestors{let _=shell_transfer_progress(dir,self.total,self.total,false);}
                }
            }
        }
        let mut clear_guard=HydrationProgressClear{target:&target,ancestors:&ancestors,total,armed:total>0&&start==0};
        if total>0&&start==0{
            unsafe{cs_report_hydration_progress(0,total);}
            let _=shell_transfer_progress(&target,0,total,true);
            for dir in &ancestors{let _=shell_transfer_progress(dir,0,total,true);}
            clear_guard.armed=true;
        }
        let m:Manifest=net.http.get(format!("{}/v1/manifest",net.endpoint)).bearer_auth(&net.token).query(&[("path",&id.path),("hash",&id.entry.hash),("object_id",&id.entry.object_id)]).send()?.error_for_status()?.json()?;
        ensure!(m.valid()&&m.entry().same(&id.entry),"version unavailable");
        for c in m.chunks.iter().skip_while(|c|c.offset+c.len as u64<=start).take_while(|c|c.offset<end){
            let response=net.http.get(format!("{}/v1/chunk",net.endpoint)).bearer_auth(&net.token).header("x-cloudsync-accept-encoding","zstd").query(&[("path",id.path.clone()),("hash",id.entry.hash.clone()),("object_id",id.entry.object_id.clone()),("offset",c.offset.to_string()),("len",c.len.to_string()),("chunk_hash",c.hash.clone())]).send()?.error_for_status()?;
            let bytes=crate::client::bounded_chunk(response,c)?;
            let a=start.max(c.offset);let z=end.min(c.offset+c.len as u64);
            out[(a-start) as usize..(z-start) as usize].copy_from_slice(&bytes[(a-c.offset) as usize..(z-c.offset) as usize]);
            if total>0{
                clear_guard.armed=true;
                unsafe{cs_report_hydration_progress(z,total);}
                if z<total{
                    let _=shell_transfer_progress(&target,z,total,true);
                    for dir in &ancestors{let _=shell_transfer_progress(dir,z,total,true);}
                }
            }
        }
        if total>0&&end<total{
            // Keep active across multi-call >4 MiB fetch slices until final range or error.
            clear_guard.armed=false;
        }
        Ok(())
    });
    match r{Ok(Ok(()))=>0,_=>1}
}


/// Repository-backed Cloud Filter connection. The callback owns only a shared
/// read session and never requires the synchronization database lock.
pub struct ResticCloud{ptr:*mut c_void,_session:Option<Box<crate::restic::SharedSession>>,_machine_witness:Option<MachineWitness>}
impl ResticCloud{
    pub fn start(root:&Path,session:crate::restic::SharedSession)->Result<Self>{
        Self::start_with_pause_hydration(root,session,false)
    }
    pub fn start_with_pause_hydration(root:&Path,session:crate::restic::SharedSession,reject_initial:bool)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(session);let mut ptr=std::ptr::null_mut();
        let machine_witness=arm_machine_witness(root)?;
        hr(unsafe{cs_connect(wide(root).as_ptr(),restic_read_range,(&mut *context as *mut crate::restic::SharedSession).cast(),i32::from(reject_initial),0,&mut ptr)})?;
        Ok(Self{ptr,_session:Some(context),_machine_witness:machine_witness})
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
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
        if next==d.identity{return Ok(())}
        let status=if old.content_id==new.content_id&&old.size==new.size{
            unsafe{cs_reidentify(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,new.size)}
        }else{
            ensure!(d.state==1,"locally modified file");
            unsafe{cs_replace(wide(p).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)}
        };
        ensure!(hr(status)?==0,"placeholder changed");Ok(())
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
            else if d.pin==2&&allow_release&&d.state==1&&d.on_disk>0{
                let r=parse_restic(&d.identity)?;
                let session=self._session.as_ref().context("repository session unavailable")?.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
                session.snapshot_available(&r)?;session.reference_node(&r)?;
                2
            }else{return Ok(())}
        }else{return Ok(())};
        if let Some(d)=&d{validate_identity(&d.identity)?;}
        if d.is_none()&&m.file_attributes()&SPECIAL_ATTRS!=0{return Ok(())}
        let id=d.as_ref().map_or(&[][..],|d|d.identity.as_slice());
        let result=hr(unsafe{cs_cache_policy(wide(p).as_ptr(),id.as_ptr(),id.len() as u32,action)});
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
extern "C" fn restic_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid repository read request");
        let r=parse_restic(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let session=unsafe{&*(ctx as *const crate::restic::SharedSession)};
        let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
        let bytes=session.read_reference(&r,offset as u64,len as usize)?;
        unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
        Ok(())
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
    open: Box<dyn Fn()->Result<Arc<WpsClient>> + Send + Sync>,
    client: std::sync::OnceLock<Option<Arc<WpsClient>>>,
}
/// Online-only Cloud Filter projection of WPS cloud files.
pub struct WpsCloud{ptr:*mut c_void,_context:Option<Box<WpsReadContext>>,
    scope:Option<selection_scope::ScopeQueue>,scope_root:Option<(u64,u64)>,_machine_witness:Option<Arc<MachineWitness>>,joint_root_active:bool}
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
fn start_selection_scope(root:&Path,machine_witness:Option<Arc<MachineWitness>>,native:bool)->(Option<selection_scope::ScopeQueue>,Option<(u64,u64)>){
    if unsafe{cs_shell_selection_scope_qualified(wide(root).as_ptr())}!=0{return (None,None)}
    let Some((volume,file))=split_file_identity(root) else{return (None,None)};
    let q=selection_scope::ScopeQueue::start_with_guard(format!("{volume:x}:{file:x}"),machine_witness,move|w,current|{
        let mut ctx=ScopeCurrent{f:current};
        let publish=if native{cs_shell_publish_native_selection_scope}else{cs_shell_publish_selection_scope};
        (unsafe{publish(wide(&w.root).as_ptr(),wide(&w.path).as_ptr(),w.root_volume,w.root_file,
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
        Self::connect_reader(root,move||Ok(client.clone()),reject_initial,true)
    }
    /// Fully resident files can be detached offline. Only the first fetch
    /// needs to open the client and qualify the original account and scope.
    pub(crate) fn start_for_detach(root:&Path,open:impl Fn()->Result<Arc<WpsClient>>+Send+Sync+'static)->Result<Self>{
        Self::connect_reader(root,open,false,false)
    }
    fn connect_reader(root:&Path,open:impl Fn()->Result<Arc<WpsClient>>+Send+Sync+'static,reject_initial:bool,regular_connection:bool)->Result<Self>{
        validate_cloud_volume(root)?;
        expose_placeholders()?;
        let mut context=Box::new(WpsReadContext{open:Box::new(open),client:Default::default()});let mut ptr=std::ptr::null_mut();
        let machine_witness=arm_machine_witness(root)?.map(Arc::new);
        let code=hr(unsafe{cs_connect(wide(root).as_ptr(),wps_read_range,(&mut *context as *mut WpsReadContext).cast(),i32::from(reject_initial),1,&mut ptr)})?;
        let joint_root_active=regular_connection&&code==0&&!ptr.is_null();
        // The scope publisher may remain inside SetAsync after a bounded
        // close. Keep the same qualified machine admission/marker handles
        // alive in both owners until their actual lifetimes end.
        let (scope,scope_root)=start_selection_scope(root,machine_witness.clone(),false);
        Ok(Self{ptr,_context:Some(context),scope,scope_root,_machine_witness:machine_witness,joint_root_active})
    }
    pub(crate) fn joint_root_lease(&self,root:&Path)->Option<JointRootLease<'_>>{
        JointRootLease::acquire(root,self._machine_witness.as_deref(),&self.joint_root_active)
    }
    pub fn status(&self,status:i32){let _=unsafe{cs_provider_status(self.ptr,status)};}
    /// Applies only to new Cloud Filter hydrate requests, never local resident bytes.
    pub fn set_pause_hydration_reject(&self,reject:bool)->Result<()>{
        hr(unsafe{cs_set_pause_hydration_reject(self.ptr,i32::from(reject))})?;Ok(())
    }
    /// Apply WPS rule presentation without fetching the contents of excluded
    /// placeholders. Ordinary excluded items use the existing local marker;
    /// provider placeholders retain their remote identity and available ranges.
    /// Foreign reparse points and the workspace's internal directory are skipped.
    pub fn reconcile_exclusions(&self,w:&crate::model::Workspace,prefixes:&[String],rules:&crate::exclusions::Rules)->Result<()>{
        use std::os::windows::fs::MetadataExt;
        w.verify()?;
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
                let result=if marked{
                    let Some(d)=details(path)? else{continue;};
                    if d.identity==EXCLUDED_ID{
                        if exclude&&d.pin==PIN_EXCLUDED{continue;}
                        hr(unsafe{cs_cache_policy(wide(path).as_ptr(),d.identity.as_ptr(),d.identity.len() as u32,i32::from(exclude))})
                    }else if parse_wps(&d.identity).is_ok(){
                        let before=if epoch.is_some()&&selection_scope::scope_path_valid(&w.root,path)&&!meta.is_dir(){
                            split_file_identity(path)
                        }else{None};
                        if (d.pin==PIN_EXCLUDED)==exclude{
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
                    hr(unsafe{cs_cache_policy(wide(path).as_ptr(),std::ptr::null(),0,1)})
                };
                if let Err(error)=result{
                    // The inclusion must not be scanned until a local marker
                    // has actually been removed; otherwise it may be reuploaded.
                    if !exclude{return Err(error).context("clear WPS exclusion state");}
                    eprintln!("WPS exclusion icon unavailable for {name}: {error:#}");
                }else{
                    shell_feedback_status(path,if exclude{crate::cloud::ShellFeedbackState::Legacy(crate::cloud::ShellSyncState::Excluded)}else{crate::cloud::ShellFeedbackState::Included});
                }
            }
        }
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
        ensure!(hr(unsafe{cs_replace(wide(p).as_ptr(),previous.as_ptr(),previous.len() as u32,next.as_ptr(),next.len() as u32,i64::try_from(new.size)?,0)})?==0,"placeholder changed before update");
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
        self.joint_root_active=false; // Revoke before any disconnect or queue drain.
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
extern "C" fn wps_read_range(ctx:*mut c_void,id:*const u8,n:u32,offset:i64,data:*mut u8,len:u32)->i32{
    let result=std::panic::catch_unwind(||->Result<()>{
        ensure!(!ctx.is_null()&&!id.is_null()&&!data.is_null()&&n<=4096&&offset>=0&&len<=4*1024*1024,"invalid WPS Cloud Filter read request");
        let identity=parse_wps(unsafe{std::slice::from_raw_parts(id,n as usize)})?;
        let start=offset as u64;
        let end=start.checked_add(len as u64).ok_or_else(||anyhow::anyhow!("range overflow"))?;
        ensure!(end<=identity.size,"WPS range out of bounds");
        if len==0{return Ok(());}
        let context=unsafe{&*(ctx as *const WpsReadContext)};
        let client=context.client.get_or_init(||(context.open)().ok()).as_ref()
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
        let bytes=client.read_range_with_size(identity.group_id,identity.file_id,start,len as usize,Some(identity.size))?;
        verify_revision()?;
        ensure!(bytes.len()==len as usize,"WPS range length mismatch");
        unsafe{std::slice::from_raw_parts_mut(data,len as usize)}.copy_from_slice(&bytes);
        Ok(())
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
}

#[cfg(test)]
mod joint_guid_checked_runtime_tests {
    use super::*;

    extern "C" {
        fn cs_shell_publish_joint_vector_checked(root:*const u16,path:*const u16,
            root_volume:u64,root_file:u64,volume:u64,file:u64,expected:*const u8,expected_len:u32,
            expected_excluded:i32,resolved_prior:i32,prop_ids:*const u8,icon_ids:*const u16,count:u32,
            current:extern "C" fn(*mut c_void)->i32,context:*mut c_void)->i32;
    }
    extern "C" fn current(context:*mut c_void)->i32 {
        if context.is_null(){return 0;}
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let lease=unsafe{&*(context.cast::<JointRootLease<'_>>())};
            i32::from(lease.current_identity().is_some())
        })).unwrap_or(0)
    }

    /// Explicitly requested installed-machine test: no permissive fallback for
    /// a portable process, missing icon binary, or CF-only registration.
    #[test]
    #[ignore="requires isolated installed Windows CF root and desktop resources"]
    fn checked_scope_reads_actual_file_property_and_declines_ordinary_directory() {
        assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
        assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(),Ok("1"));
        assert!(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_some_and(|p|Path::new(&p).is_file()));
        let mut fixture=sync_root_tempdir("joint-guid-checked-").unwrap();
        fixture.disable_cleanup(true);
        let root=fixture.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let root=root.canonicalize().unwrap();
        let provider=Provider::start_with_options(&root,"http://127.0.0.1:9".into(),"isolated-joint-guid-test".into(),false,true).unwrap();
        let report=shell_query_sync_root(&root).unwrap();
        assert!(report.registry_present&&report.cf_owned&&report.by_id_found&&report.by_folder_found);
        assert_eq!(report.by_id_property_ids,vec![1,2,3,4,5,6]);
        assert_eq!(report.by_folder_property_ids,vec![1,2,3,4,5,6]);
        let dir=root.join("ordinary-directory");std::fs::create_dir(&dir).unwrap();
        let relative="ordinary-directory/empty.bin";
        let file=root.join(relative);
        let expected=Entry{kind:"file".into(),hash:digest(b""),revision:1,object_id:"synthetic-object".into(),..Default::default()};
        assert!(provider.install(&root,relative,&Entry::default(),&expected).unwrap());
        {
            let lease=provider.joint_root_lease(&root).expect("active actual machine/root lease is mandatory");
            let r=lease.current_identity().unwrap();
            let item=lease.native_placeholder(&file,relative).unwrap();
            assert!(item.in_sync&&!item.excluded&&item.entry.same(&expected));
            assert!(lease.native_placeholder(&dir,"ordinary-directory").is_none());
            let context=(&lease as *const JointRootLease<'_>).cast_mut().cast::<c_void>();
            let invoke=|path:&Path,physical:(u64,u64),raw:&[u8],ctx:*mut c_void|{
                unsafe {cs_shell_publish_joint_vector_checked(wide(&root).as_ptr(),wide(path).as_ptr(),
                    r.0,r.1,physical.0,physical.1,raw.as_ptr(),raw.len() as u32,0,0,
                    [1u8].as_ptr(),[202u16].as_ptr(),1,current,ctx)}
            };
            let before=shell_read_item_properties(&file).unwrap().custom_states;
            let mut wrong=item.identity.clone();wrong[0]^=1;
            assert_ne!(invoke(&file,item.physical,&wrong,context),0,"wrong raw identity must not dispatch");
            assert_ne!(invoke(&file,item.physical,&item.identity,std::ptr::null_mut()),0,"missing root witness must not dispatch");
            assert_eq!(shell_read_item_properties(&file).unwrap().custom_states,before);
            let directory_before=shell_read_item_properties(&dir).unwrap().custom_states;
            assert_ne!(invoke(&dir,split_file_identity(&dir).unwrap(),&item.identity,context),0,"ordinary directory must not inherit a file witness");
            assert_eq!(shell_read_item_properties(&dir).unwrap().custom_states,directory_before);
            assert_eq!(invoke(&file,item.physical,&item.identity,context),0,"actual witnessed native SetAsync failed");
            let after=shell_read_item_properties(&file).unwrap();
            assert!(after.custom_states.iter().any(|p|p.id==1&&p.icon_reference.ends_with(",-202")),"actual Details Shell property not read back");
            assert_eq!(lease.native_placeholder(&file,relative).unwrap().physical,item.physical);
        }
        drop(provider);
        revert_tree(&root,false).unwrap();ensure_plain_tree(&root).unwrap();unregister(&root).unwrap();
        assert!(!owned_root(&root).unwrap());assert!(!explorer_registered(&root).unwrap());
        fixture.disable_cleanup(false);
    }
}
#[cfg(test)]
impl Provider {
    /// Test-only checked API for an isolated synthetic, reconciled directory.
    /// The fixture verifies native SetAsync and reads the real Shell property;
    /// this is not a general production policy/dispatch grant.
    pub(crate) fn fixture_indexed_directory_shell_roundtrip(&self,root:&Path,index:&crate::index::Index,epoch:&str,relative:&str)->Result<()> {
        extern "C" {
            fn cs_shell_publish_joint_indexed_directory_checked(root:*const u16,path:*const u16,root_volume:u64,root_file:u64,
                volume:u64,file:u64,prop_ids:*const u8,icon_ids:*const u16,count:u32,
                current:extern "C" fn(*mut c_void)->i32,context:*mut c_void)->i32;
        }
        struct Current<'a>{held:&'a JointDirectoryHold<'a>, index:&'a crate::index::Index,proof:&'a crate::index::JointDirectoryReceipt}
        extern "C" fn checked(context:*mut c_void)->i32 {
            if context.is_null(){return 0;}
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                let c=unsafe{&*context.cast::<Current<'_>>()};
                i32::from(c.held.current_identity()==Some(c.proof.physical)&&
                    c.index.joint_directory_receipt(&c.proof.path,&c.proof.remote_epoch).ok().flatten().as_ref()==Some(c.proof))
            })).unwrap_or(0)
        }
        let proof=index.joint_directory_receipt(relative,epoch)?.context("no committed directory receipt from actual reconcile")?;
        let lease=self.joint_root_lease(root).context("no current machine root lease")?;
        ensure!(lease.current_identity()==Some(proof.root),"receipt root differs from live root");
        let path=root.join(relative);
        let held=lease.ordinary_directory(&path,relative).context("no held ordinary directory proof")?;
        ensure!(held.current_identity()==Some(proof.physical),"receipt differs from actual directory");
        let before=shell_read_item_properties(&path)?.custom_states;
        let context=Current{held:&held,index,proof:&proof};
        let context=(&context as *const Current<'_>).cast_mut().cast::<c_void>();
        let invoke=|context|unsafe{cs_shell_publish_joint_indexed_directory_checked(wide(root).as_ptr(),wide(&path).as_ptr(),
            proof.root.0,proof.root.1,proof.physical.0,proof.physical.1,[1u8].as_ptr(),[202u16].as_ptr(),1,checked,context)};
        ensure!(invoke(std::ptr::null_mut())!=0,"missing committed context dispatched");
        ensure!(shell_read_item_properties(&path)?.custom_states==before,"negative control modified actual Shell property");
        let result=invoke(context);ensure!(result==0,"checked directory native publication HRESULT 0x{:08X}",result as u32);
        let after=shell_read_item_properties(&path)?;
        ensure!(after.custom_states.iter().any(|p|p.id==1&&p.icon_reference.ends_with(",-202")),"actual directory Details property absent");
        ensure!(held.current_identity()==Some(proof.physical)&&index.joint_directory_receipt(relative,epoch)?==Some(proof),"directory receipt changed");
        Ok(())
    }
}
#[cfg(test)]
mod native_selection_scope_runtime_tests{
    use super::*;
    #[test]
    #[ignore="requires isolated installed Windows CF root and desktop resources"]
    fn fresh_native_selection_scope_excludes_reincludes_and_leaves_legacy_schema(){
        assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
        assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(),Ok("1"));
        let mut temp=sync_root_tempdir("native-selection-actual-").unwrap();temp.disable_cleanup(true);
        let legacy=temp.path().join("legacy");std::fs::create_dir(&legacy).unwrap();let legacy=legacy.canonicalize().unwrap();
        let endpoint="http://127.0.0.1:9";let token="synthetic-native-selection-test-token";
        let mut legacy_provider=Provider::start(&legacy,endpoint.into(),token.into()).unwrap();
        let before=shell_query_sync_root(&legacy).unwrap();
        assert!(before.by_id_found&&before.by_folder_found&&before.by_id_property_ids!=vec![1]);
        legacy_provider.disconnect().unwrap();drop(legacy_provider);
        let legacy_provider=Provider::start_native_client(&legacy,endpoint.into(),token.into(),false,false).unwrap();
        let after=shell_query_sync_root(&legacy).unwrap();
        assert_eq!(before.by_id_property_ids,after.by_id_property_ids);assert_eq!(before.by_folder_property_ids,after.by_folder_property_ids);
        assert!(legacy_provider.selection_scope.is_none(),"legacy schema must not be migrated");
        drop(legacy_provider);unregister(&legacy).unwrap();
        assert!(!owned_root(&legacy).unwrap()&&!explorer_registered(&legacy).unwrap());
        let root=temp.path().join("fresh");let state=temp.path().join("state");
        std::fs::create_dir(&root).unwrap();std::fs::create_dir(&state).unwrap();
        let workspace=crate::model::Workspace::open(&root,&state).unwrap();
        let database=crate::index::Index::open(&workspace.state.join("index.db"),&workspace.root).unwrap();
        let provider=Provider::start_native_client(&workspace.root,endpoint.into(),token.into(),false,false).unwrap();
        let report=shell_query_sync_root(&workspace.root).unwrap();
        assert_eq!(report.by_id_property_ids,vec![1]);assert_eq!(report.by_folder_property_ids,vec![1]);
        assert!(provider.selection_scope.is_some(),"fresh installed Native scope worker required");
        let e=Entry{kind:"file".into(),hash:digest(b""),revision:1,object_id:"synthetic-native-object".into(),..Entry::default()};
        assert!(provider.install(&workspace.root,"empty.bin",&Entry::default(),&e).unwrap());
        let file=workspace.root.join("empty.bin");let identity_before=details(&file).unwrap().unwrap().identity;
        let wait=|resource:u16|{
            let end=std::time::Instant::now()+Duration::from_secs(10);
            loop{
                if shell_read_item_properties(&file).is_ok_and(|p|p.custom_states.len()==1&&p.custom_states[0].id==1&&p.custom_states[0].icon_reference.ends_with(&format!(",-{resource}"))){return}
                assert!(std::time::Instant::now()<end,"actual Native selection Scope property not read back ({resource})");
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        let excluded=crate::exclusions::Rules::parse("path:empty.bin").unwrap();
        provider.service_policy(&workspace,&crate::observer::Scan::Full(true),&excluded,&database).unwrap();
        assert_eq!(placeholder_is_excluded(&file).unwrap(),Some(true));wait(231);
        let included=crate::exclusions::Rules::parse("").unwrap();
        provider.service_policy(&workspace,&crate::observer::Scan::Full(true),&included,&database).unwrap();
        assert_eq!(placeholder_is_excluded(&file).unwrap(),Some(false));wait(202);
        assert_eq!(details(&file).unwrap().unwrap().identity,identity_before);
        drop(provider);revert_tree(&workspace.root,false).unwrap();ensure_plain_tree(&workspace.root).unwrap();unregister(&workspace.root).unwrap();
        assert!(!owned_root(&workspace.root).unwrap()&&!explorer_registered(&workspace.root).unwrap());
        drop(database);drop(workspace);temp.disable_cleanup(false);
    }
}