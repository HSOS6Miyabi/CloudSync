//! Windows calls behind `cloud_native`: placeholder identity and state, Explorer
//! status and the pending audit. The provider itself stays in `cloud_windows.rs`.
use crate::{model::{Entry,valid_path},repository_reference::Reference};
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{ffi::c_void,os::windows::ffi::OsStrExt,path::Path,time::UNIX_EPOCH};
use wps365_sdk::client::WpsIdentity;
#[path="cloud_directory_feedback.rs"]
mod directory_feedback;
#[doc(hidden)] pub use directory_feedback::{DirectoryActivity,DirectoryFeedback};
#[path="cloud_issue_tree.rs"]
mod issue_tree;
#[doc(hidden)] pub use issue_tree::IssueTree;
extern "C"{
    fn cs_hide_local_directory(p:*const u16)->i32;
    fn cs_file_id(p:*const u16,volume:*mut u64,id:*mut u64)->i32;
    fn cs_is_cloud(p:*const u16)->i32;
    fn cs_file_id_and_cloud(p:*const u16,volume:*mut u64,id:*mut u64,cloud:*mut i32)->i32;
    fn cs_query(p:*const u16,b:*mut u8,cap:u32,len:*mut u32,state:*mut i32,size:*mut u64,on_disk:*mut u64,pinned:*mut i32)->i32;
    fn cs_local_data_available(p:*const u16)->i32;
    fn cs_is_local_excluded_handle(raw_handle:*mut c_void)->i32;
    fn cs_mark_work_item_excluded(root:*const u16,p:*const u16)->i32;
    fn cs_notify_sync_result(p:*const u16)->i32;
    fn cs_shell_transfer_progress(p:*const u16,completed:u64,total:u64,active:i32)->i32;
    fn cs_shell_sync_status(p:*const u16,state:i32)->i32;
    fn cs_shell_processor_badges(p:*const u16,mask:u32)->i32;
    fn cs_shell_read_sync_flags(p:*const u16,value:*mut u32)->i32;
    fn cs_shell_probe_pending(p:*const u16,mask_out:*mut u32)->i32;
    fn cs_probe_cf_pending(p:*const u16,is_sync_root:i32,mask_out:*mut u32)->i32;
    fn cs_shell_registered(p:*const u16)->i32;
    fn cs_shell_read_item_properties(p:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    fn cs_root_owned(p:*const u16)->i32;
    fn cs_mark_synced_directory(p:*const u16,volume:u64,file_id:u64,verified:*mut i32)->i32;
    fn cs_mark_resident(p:*const u16,id:*const u8,len:u32,size:u64,modified:u64,volume:u64,file_id:u64)->i32;
}
#[derive(Serialize,Deserialize)]
#[doc(hidden)] pub struct Identity{pub(crate) provider:String,#[doc(hidden)] pub path:String,#[doc(hidden)] pub entry:Entry}
pub fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
pub fn hr(v:i32)->Result<i32>{ensure!(v>=0,"Cloud Filter HRESULT 0x{:08X}",v as u32);Ok(v)}
pub fn hide_local_directory(p:&Path)->Result<()>{
    hr(unsafe{cs_hide_local_directory(wide(p).as_ptr())})?;Ok(())
}
pub fn identity(p:&str,e:&Entry)->Result<Vec<u8>>{
    let b=serde_json::to_vec(&Identity{provider:"CloudSync.Native".into(),path:p.into(),entry:e.wire()})?;
    ensure!(b.len()<=4096,"Cloud Filter identity exceeds 4096 bytes");Ok(b)
}
pub fn directory_marker(id:&[u8])->bool{
    id==b"CloudSync.Directory.v1" || id==b"CloudSync.WPS.Directory.v1"
}
pub const EXCLUDED_ID:&[u8]=b"CloudSync.Excluded";
pub const RESIDENT_SYNCED_PREFIX_V1:&[u8]=b"CloudSync.Resident.v1:";
pub const RESIDENT_SYNCED_PREFIX_V2:&[u8]=b"CloudSync.Resident.v2:";
pub fn resident_synced_identity(hash:&str)->Result<Vec<u8>>{
    ensure!(crate::model::valid_hash(hash),"invalid resident synced hash");
    let mut out=Vec::with_capacity(RESIDENT_SYNCED_PREFIX_V2.len()+64);
    out.extend_from_slice(RESIDENT_SYNCED_PREFIX_V2);
    out.extend_from_slice(hash.to_ascii_lowercase().as_bytes());
    Ok(out)
}
pub fn parse_resident_hash(b:&[u8])->Option<&str>{
    let rest=b.strip_prefix(RESIDENT_SYNCED_PREFIX_V2)
        .or_else(||b.strip_prefix(RESIDENT_SYNCED_PREFIX_V1))?;
    if rest.len()!=64||!rest.iter().all(|c|matches!(c,b'0'..=b'9'|b'a'..=b'f')){return None;}
    std::str::from_utf8(rest).ok()
}
/// Return the verified resident BLAKE3 digest only when `p` is a clean,
/// fully-on-disk, non-excluded `CloudSync.Resident.v2` (or legacy `v1`) placeholder matching `expected_size`.
pub fn resident_placeholder_clean_hash(p:&Path,expected_size:u64)->Result<Option<String>>{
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
/// Probe one path for pending CFAPI / Shell status in O(1) without hydrating or reading bytes.
pub fn probe_pending_status(p:&Path,is_sync_root:bool)->super::PendingProbe{
    let mut cf_mask=0u32;
    let mut shell_mask=0u32;
    let w=wide(p);
    let _=unsafe{cs_probe_cf_pending(w.as_ptr(),i32::from(is_sync_root),&mut cf_mask)};
    let _=unsafe{cs_shell_probe_pending(w.as_ptr(),&mut shell_mask)};
    super::PendingProbe{
        cf_not_in_sync:(cf_mask&1)!=0,
        non_placeholder:(cf_mask&2)!=0,
        shell_sts_pending:(shell_mask&4)!=0,
        shell_provider_pending:(shell_mask&8)!=0,
    }
}
#[doc(hidden)] pub fn path_is_work_or_child(path:&Path)->bool{
    path.components().any(|c|matches!(c,std::path::Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(crate::model::WORK)))
}
#[doc(hidden)] pub fn is_local_excluded_handle(file:&std::fs::File)->bool{
    use std::os::windows::io::AsRawHandle;
    unsafe{cs_is_local_excluded_handle(file.as_raw_handle() as _)==0}
}
pub fn is_local_excluded_path(path:&Path)->bool{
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
pub fn exclude_internal_work_dir(root:&Path)->u32{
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
            shell_feedback_status(&item,super::ShellFeedbackState::Legacy(super::ShellSyncState::Excluded));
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
pub fn root_or_selected_pending(root:&Path,selected_dirs:&[std::path::PathBuf])->Option<Vec<(std::path::PathBuf,super::PendingProbe)>>{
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
#[doc(hidden)] pub fn settle_synced_directory_now(name:&str,path:&Path,key:&str)->Result<()>{
    DirectoryFeedback::default().force_settle(name,path,key)
}
/// The shared observer does not traverse unrelated reparse directories.
/// Cloud Filter directories are recognized through the native provider API.
pub fn pending_audit_directory(path:&Path,m:&std::fs::Metadata)->bool{
    use std::os::windows::fs::MetadataExt;
    m.is_dir()&&!m.file_type().is_symlink()&&(m.file_attributes()&0x400==0||is_placeholder(path))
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
    scheduler:&mut super::PendingAuditScheduler,
    force:bool,
    lookup_baseline:impl Fn(&str)->Option<Entry>,
    file_badge_mask:impl Fn(&str)->u32,
    dir_badge_mask:impl Fn(&str)->u32,
    settle_dir:impl Fn(&str,&Path,&str)->Result<()>,
)->super::PendingAuditOutcome{
    use std::collections::BTreeSet;
    use std::time::Instant;
    let mut outcome=super::PendingAuditOutcome::default();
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
    let walk=super::pending_walk::collect(root,4096,|rel|rules.excludes(rel),pending_audit_directory);
    if !walk.complete{outcome.needs_resync=true;}
    let mut dirs_to_settle:Vec<(String,std::path::PathBuf,String)>=Vec::new();
    let mut blocked_dirs:BTreeSet<String>=BTreeSet::new();
    use super::pending_walk::block_ancestors as mark_ancestors_blocked;
    for item in &walk.items{
            let rel=item.rel.clone();let path=item.path.clone();let meta=&item.metadata;
            if item.excluded{
                if matches!(shell_processor_badges(&path,0),Ok(true)){
                    outcome.healed_badges=outcome.healed_badges.saturating_add(1);
                }
                if probe_pending_status(&path,false).is_pending(){
                    shell_feedback_status(&path,super::ShellFeedbackState::Legacy(super::ShellSyncState::Excluded));
                    outcome.healed_excluded=outcome.healed_excluded.saturating_add(1);
                }
                continue;
            }
            if meta.is_dir(){
                let key=crate::model::file_key(&path,meta);
                if key.is_empty(){outcome.needs_resync=true;mark_ancestors_blocked(&rel,&mut blocked_dirs);}
                else{dirs_to_settle.push((rel,path,key));}
                continue;
            }
            if !meta.is_file(){continue;}
            if !probe_pending_status(&path,false).is_pending(){continue;}
            if matches!(shell_read_sync_flags(&path),Ok(Some(flags)) if flags&0x10!=0){
                continue;
            }
            let Some(base)=lookup_baseline(&rel).filter(|b|b.kind=="file") else{
                outcome.needs_resync=true;
                mark_ancestors_blocked(&rel,&mut blocked_dirs);
                continue;
            };
            if is_placeholder(&path){
                // The generic ordinary providers own resident hashes only;
                // native Server additionally owns its full remote identity.
                // Never treat an arbitrary valid Native/Restic encoding (or
                // dirty/unknown CF item) as a verified current placeholder.
                let physical=crate::model::file_key(&path,meta);
                let verified=details(&path).ok().flatten().is_some_and(|d|{
                    if d.pin==PIN_EXCLUDED||d.identity==EXCLUDED_ID||d.state!=1||d.size!=base.size
                        ||physical.is_empty()||(!base.file_key.is_empty()&&physical!=base.file_key){return false;}
                    let resident=resident_placeholder_clean_hash(&path,base.size).ok().flatten().as_deref()==Some(base.hash.as_str());
                    let native=driver=="cloudsync"&&parse(&d.identity).ok().is_some_and(|id|
                        super::pending_proof::native_current(&rel,&id.path,&id.entry,&base,d.size));
                    (resident||native)&&file_id(&path).ok().as_deref()==Some(physical.as_str())
                        &&details(&path).ok().flatten().is_some_and(|now|now.identity==d.identity&&now.size==d.size&&now.state==1&&now.pin==d.pin)
                });
                if verified&&owned_root(root).unwrap_or(false)&&refresh_verified_item(&path){outcome.healed_files=outcome.healed_files.saturating_add(1);}
                else{outcome.needs_resync=true;mark_ancestors_blocked(&rel,&mut blocked_dirs);}
                continue;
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
    dirs_to_settle.sort_by(|a,b|b.0.matches('/').count().cmp(&a.0.matches('/').count()));
    for (rel_dir,abs_dir,key) in dirs_to_settle{
        if !walk.directory_settle_allowed(&rel_dir,&blocked_dirs){continue;}
        if settle_dir(&rel_dir,&abs_dir,&key).is_ok(){
            outcome.healed_dirs=outcome.healed_dirs.saturating_add(1);
        }else{outcome.needs_resync=true;mark_ancestors_blocked(&rel_dir,&mut blocked_dirs);continue;}
        let dmask=dir_badge_mask(&rel_dir);
        if matches!(shell_processor_badges(&abs_dir,dmask),Ok(true)){
            outcome.healed_badges=outcome.healed_badges.saturating_add(1);
        }
    }
    if let Some(remaining)=root_or_selected_pending(root,&[]){
        outcome.remaining_pending=remaining.into_iter().map(|_|".".to_owned()).collect();
        scheduler.record_unresolved(now);
    }else if outcome.needs_resync||!walk.complete{
        scheduler.record_unresolved(now);
    }else{
        scheduler.record_healed(now);
    }
    super::emit_pending_audit_notice(driver,&outcome);
    outcome
}
pub struct Details{#[doc(hidden)] pub identity:Vec<u8>,#[doc(hidden)] pub state:i32,#[doc(hidden)] pub size:u64,#[doc(hidden)] pub on_disk:u64,#[doc(hidden)] pub pin:i32}
pub fn details(p:&Path)->Result<Option<Details>>{
    let mut b=vec![0;4096];let mut n=0;let mut state=0;let mut size=0;let mut on_disk=0;let mut pinned=0;
    let status=hr(unsafe{cs_query(wide(p).as_ptr(),b.as_mut_ptr(),b.len() as u32,&mut n,&mut state,&mut size,&mut on_disk,&mut pinned)})?;
    if status==1{return Ok(None);}
    ensure!(n<=4096,"invalid placeholder identity");b.truncate(n as usize);
    Ok(Some(Details{identity:b,state,size,on_disk,pin:pinned}))
}
/// A local upload may consume only a fully resident placeholder with a
/// CloudSync file identity, not a namespace/projection marker, foreign
/// provider's item or a placeholder that requires recall. The upload source
/// guard also checks exact native identity, root ownership and occupancy.
pub fn qualified_resident_upload_placeholder(p:&Path,expected_size:u64)->Result<bool>{
    if !is_placeholder(p){return Ok(false)}
    let Some(d)=details(p)? else{return Ok(false)};
    if !(0..=4).contains(&d.pin)||d.pin==PIN_EXCLUDED||d.identity==EXCLUDED_ID||
        directory_marker(&d.identity)||d.size!=expected_size||d.on_disk!=expected_size{return Ok(false)}
    let owned=parse_resident_hash(&d.identity).is_some()||parse(&d.identity).is_ok()||
        parse_wps(&d.identity).is_ok()||parse_restic(&d.identity).is_ok();
    if !owned{return Ok(false)}
    local_thumbnail_available(p)
}
/// Local thumbnail generation is allowed only when opening data cannot fetch
/// cloud content. Metadata and Cloud Filter info are read without hydration.
pub fn local_thumbnail_available(p:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_local_data_available(wide(p).as_ptr())})?==0)
}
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
pub fn publish_inclusion(path:&Path,exclude:bool){
    use super::{ShellFeedbackState,ShellSyncState};
    shell_feedback_status(path,if exclude{ShellFeedbackState::Legacy(ShellSyncState::Excluded)}else{ShellFeedbackState::Included});
}
pub fn shell_transfer_progress(p:&Path,completed:u64,total:u64,active:bool)->Result<()>{
    shell_display_transfer(p,completed,total,active,false)
}
pub fn shell_display_transfer(p:&Path,completed:u64,total:u64,active:bool,upload:bool)->Result<()>{
    // Explorer can aggregate a child's exclusion onto an included parent.
    if active && completed==0 && total>0 && p.is_dir()
        && matches!(shell_read_sync_flags(p),Ok(Some(flags)) if flags&0x100!=0)
        && matches!(placeholder_is_excluded(p),Ok(None|Some(false))){
        publish_inclusion(p,false);
    }
    let phase=if !active{0}else if upload{2}else{1};
    hr(unsafe{cs_shell_transfer_progress(wide(p).as_ptr(),completed,total,phase)})?;Ok(())
}
pub fn shell_sync_status(p:&Path,state:super::ShellSyncState){
    shell_feedback_status(p,super::ShellFeedbackState::Legacy(state));
}
/// Publish provider-owned preprocessor icons (`#241..#246`) on a file or directory
/// inside an owned CloudSync sync root without clobbering exclusion/error/meter badges.
/// Bits: 1=crypt, 2=compress, 4=pack, 8=preview, 16=split, 32=decrypt-error.
/// Returns `Ok(true)` only when Explorer accepted the property update (`S_OK`).
pub fn shell_processor_badges(p:&Path,mask:u32)->Result<bool>{
    let code=hr(unsafe{cs_shell_processor_badges(wide(p).as_ptr(),mask & 63)})?;
    Ok(code==0)
}
pub fn shell_feedback_status(p:&Path,state:super::ShellFeedbackState){
    let result=unsafe{cs_shell_sync_status(wide(p).as_ptr(),state.native_code())};
    if shell_feedback_first_failure(result,&SHELL_STATUS_FAILURE_REPORTED){
        use std::io::Write;
        let _=writeln!(std::io::stderr().lock(),"Explorer status update failed; display feedback only.");
    }
}
/// Call only after a backend has verified the current version and physical
/// identity. The volatile tuple can outlive the process even if Explorer no
/// longer returns the transfer flags. Refresh that view in both cases.
pub fn refresh_verified_item(p:&Path)->bool{
    let status=unsafe{cs_shell_sync_status(wide(p).as_ptr(),super::ShellFeedbackState::VerifiedCurrent.native_code())};
    // The native property writer already invalidates the exact shell
    // item. Only a failed write needs the independent refresh fallback.
    if status<0 { notify_sync_result(p); }
    status>=0
}
pub fn shell_read_sync_flags(p:&Path)->Result<Option<u32>>{
    let mut value=0;let code=hr(unsafe{cs_shell_read_sync_flags(wide(p).as_ptr(),&mut value)})?;
    Ok((code==0).then_some(value))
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
/// Diagnostic snapshot only: a missing or partial custom-state vector is not proof of absence or a publication ACK.
pub fn shell_read_item_properties(p:&Path)->Result<ShellItemProperties>{
    let w=wide(p);
    let mut buf=vec![0u8;65536];
    let mut written=0u32;
    hr(unsafe{cs_shell_read_item_properties(w.as_ptr(),buf.as_mut_ptr(),buf.len() as u32,&mut written)})?;
    buf.truncate(written as usize);
    Ok(serde_json::from_slice(&buf)?)
}
pub const PIN_UNSPECIFIED:i32=0;
pub const PIN_PINNED:i32=1;
pub const PIN_UNPINNED:i32=2;
pub const PIN_EXCLUDED:i32=3;
pub const PIN_INHERIT:i32=4;
#[derive(Serialize,Deserialize)]
pub struct ResticIdentity{#[doc(hidden)] pub provider:String,#[doc(hidden)] pub reference:Reference}
pub fn parse_restic(b:&[u8])->Result<Reference>{
    let i:ResticIdentity=serde_json::from_slice(b)?;
    ensure!(i.provider=="CloudSync.Restic","foreign repository placeholder");i.reference.validate()?;Ok(i.reference)
}
pub fn parse_wps(b:&[u8])->Result<WpsIdentity>{WpsIdentity::parsed(b)}
pub fn parse(b:&[u8])->Result<Identity>{let id:Identity=serde_json::from_slice(b)?;ensure!(id.provider=="CloudSync.Native"&&valid_path(&id.path)&&id.entry.kind=="file"&&id.entry.valid(),"invalid placeholder identity");Ok(id)}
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
    fn one_attribute_handle_identity_and_cloud_match_existing_observations(){
        let fixture=tempfile::tempdir().unwrap();let root=fixture.path().canonicalize().unwrap();
        let path=root.join("ordinary.txt");std::fs::write(&path,b"owned ordinary fixture").unwrap();
        let old=file_id(&path).unwrap();assert!(!is_placeholder(&path));
        assert_eq!(file_id_and_cloud(&path),(old.clone(),false));
        assert_eq!(file_id_and_cloud(&root),(file_id(&root).unwrap(),is_placeholder(&root)));
        let renamed=root.join("renamed.txt");std::fs::rename(&path,&renamed).unwrap();
        assert_eq!(file_id_and_cloud(&renamed),(old,false));
        assert_eq!(file_id_and_cloud(&path),(String::new(),false));
        assert_eq!(std::fs::read(&renamed).unwrap(),b"owned ordinary fixture");
    }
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
        assert_eq!(file_id_and_cloud(&path),(native_verbatim.clone(),is_placeholder(&path)));
        assert_eq!(file_id_and_cloud(&canonical),(native_verbatim,is_placeholder(&canonical)));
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
/// Shared scanner observation: same native identity and placeholder semantics
/// as the two original functions, one path conversion and one attribute
/// handle on success. All old long-path/error behavior remains in the slow
/// path; no stale metadata attribute is used to infer ordinary/CF state.
#[doc(hidden)]
#[inline]
pub fn file_id_and_cloud(p:&Path)->(String,bool){
    let w=wide(p);let(mut v,mut i,mut cloud)=(0,0,0);
    let result=unsafe{cs_file_id_and_cloud(w.as_ptr(),&mut v,&mut i,&mut cloud)};
    if result>=0{return (format!("{v:x}:{i:x}"),cloud==1)}
    (file_id(p).unwrap_or_default(),is_placeholder(p))
}

pub fn placeholder(p:&Path)->Result<Option<Entry>>{placeholder_at(p,"")}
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
pub fn owned_root(root:&Path)->Result<bool>{
    Ok(hr(unsafe{cs_root_owned(wide(root).as_ptr())})?==0)
}
