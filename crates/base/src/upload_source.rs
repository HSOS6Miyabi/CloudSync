//! CloudSync policy/UI wrapper over the SDK's shared non-interfering source.
//! Native file identity, per-file USN, shared read access and file-local
//! deferral have one implementation in cloudsync-transfer-io. This layer
//! alone owns registered-root/CFAPI qualification, approved link policy and
//! Explorer waiting status; no provider-specific policy lives in the SDK.
use std::{collections::HashMap,fs::File,path::{Path,PathBuf},sync::{LazyLock,Mutex}};
use cloudsync_transfer_io::source::{StableSource,SpecialKind,Result,deferred_error};
pub use cloudsync_transfer_io::source::{UploadSourceError,is_deferred,ActualConsumedContent,ContentDigest,ContentProofMode,ContentProofObserver,SourceGenerationToken,ReplacementWriteFence};

// Waiting can be reported before an upload is planned. If the subsequent
// scan sees identical content, no upload admission will otherwise clear it.
// Track only actual Busy observations in this process, not all scanned paths.
struct BusyScans{next:u64,paths:HashMap<PathBuf,u64>}
static BUSY_SCANS:LazyLock<Mutex<BusyScans>>=LazyLock::new(||Mutex::new(BusyScans{next:0,paths:HashMap::new()}));
fn scan_key(path:&Path)->PathBuf{std::path::absolute(path).unwrap_or_else(|_|path.to_owned())}
fn waiting_generation(path:&Path)->Option<u64>{
    BUSY_SCANS.lock().unwrap_or_else(|e|e.into_inner()).paths.get(path).copied()
}
#[doc(hidden)] pub fn has_waiting_scan(path:&Path)->bool{
    if path.is_absolute(){waiting_generation(path).is_some()}
    else{waiting_generation(&scan_key(path)).is_some()}
}
/// Positive sharing conflict already established by a caller.
#[doc(hidden)] pub fn mark_waiting(path:&Path){
    let key=scan_key(path);
    let mut pending=BUSY_SCANS.lock().unwrap_or_else(|e|e.into_inner());
    pending.next=pending.next.wrapping_add(1).max(1);
    let generation=pending.next;pending.paths.insert(key,generation);
    // Serialize only this internal display fact (not a user file handle) so
    // a concurrent successful scan cannot overtake a later Busy report.
    crate::platform::publish_file_feedback(path,crate::platform::FileFeedback::WaitingUpload);
}
/// Call only after a successful ordinary leaf observation/read. The scan's
/// exact file key and size must still identify a newly admitted shared-readable
/// leaf. No native open/COM work for the usual untracked healthy file.
#[doc(hidden)] pub fn scan_resolved(path:&Path,expected_key:&str,expected_size:u64){
    if expected_key.is_empty(){return}
    // The normal scanner already supplies an absolute path. Avoid a path
    // allocation, filesystem call or shell operation for its healthy leaves.
    if path.is_absolute()&&waiting_generation(path).is_none(){return}
    let key=scan_key(path);
    let Some(generation)=waiting_generation(&key)else{return};
    // This real file observation may involve slow storage. Never hold the
    // process display map during it, and cannot resolve a newer Busy record.
    let Ok(current)=StableSource::open(&key)else{return};
    if current.legacy_file_key()!=expected_key||current.len()!=expected_size{return}
    resolve_waiting(path,Some(generation));
}
/// Restart recovery for an independently known previous deferred exact path.
/// This is intentionally not an ordinary per-file scan hook: only call it for
/// a retained deferred record or an already established shell readback.
#[cfg(windows)]
#[doc(hidden)] pub fn resolve_observed_waiting(path:&Path,expected_key:&str,expected_size:u64){
    if expected_key.is_empty(){return}
    let key=scan_key(path);
    if waiting_generation(&key).is_some(){scan_resolved(&key,expected_key,expected_size);return}
    let Ok(props)=crate::cloud_native::shell_read_item_properties(&key)else{return};
    // The legacy owner publishes either exact language label and icon -239.
    // V3's bilingual vector is separate; the native state15 writer will
    // independently check current owned item and exact resource identity.
    if !props.custom_states.iter().any(|row|legacy_waiting_badge(row.id,&row.value,&row.icon_reference)){return}
    let Ok(current)=StableSource::open(&key)else{return};
    if current.legacy_file_key()!=expected_key||current.len()!=expected_size{return}
    // No newer in-process Busy may have appeared during this readback/probe.
    resolve_waiting(&key,None);
}
#[cfg(windows)]
fn legacy_waiting_badge(id:i32,label:&str,icon:&str)->bool{
    id==2&&matches!(label,"Waiting for file lock to be released"|"等待文件锁释放")
        &&icon.rsplit_once(',').is_some_and(|(module,resource)|!module.is_empty()&&resource=="-239")
}
#[cfg(not(windows))]
#[doc(hidden)] pub fn resolve_observed_waiting(_:&Path,_:&str,_:u64){}
fn resolve_waiting(path:&Path,observed:Option<u64>)->bool{
    let key=scan_key(path);
    let mut pending=BUSY_SCANS.lock().unwrap_or_else(|e|e.into_inner());
    if pending.paths.get(&key).copied()!=observed{return false}
    pending.paths.remove(&key);
    crate::platform::publish_file_feedback(path,crate::platform::FileFeedback::ResolvedWaitingUpload);
    true
}

/// The scanner can encounter an actual sharing conflict before source admission.
pub fn scan_deferred(path:&Path,error:&(dyn std::error::Error+'static))->Option<UploadSourceError>{
    let result=deferred_error(error);
    match result{
        Some(UploadSourceError::Busy)=>mark_waiting(path),
        Some(UploadSourceError::Linked)=>{
            let mut held=HELD_LINKS.lock().unwrap_or_else(|e|e.into_inner());
            if held.len()<MAX_HELD_LINKS{held.insert(path.to_path_buf());}
        }
        _=>{}
    }
    result
}
const MAX_HELD_LINKS:usize=32;
/// Seen since the last report. Every pass looks at held files again.
static HELD_LINKS:std::sync::Mutex<std::collections::BTreeSet<PathBuf>>=std::sync::Mutex::new(std::collections::BTreeSet::new());
/// Report a pass that left files waiting, naming those a user can release.
#[doc(hidden)] pub fn emit_sync_deferred(){
    let held=std::mem::take(&mut *HELD_LINKS.lock().unwrap_or_else(|e|e.into_inner()));
    crate::sync_protocol::emit_sync_deferred(&held.iter().map(|p|p.to_string_lossy().into_owned()).collect::<Vec<_>>());
}
/// The file has a hard link CloudSync did not create. Unlike the other
/// reasons this one lasts, and the scan still saw the file.
#[doc(hidden)] pub fn is_foreign_link(error:&(dyn std::error::Error+'static))->bool{
    matches!(deferred_error(error),Some(UploadSourceError::Linked))
}
/// Capabilities of the owning workspace, never inferred from backend name.
#[derive(Clone,Copy,Debug)]
#[doc(hidden)] pub struct WorkspaceSourcePolicy{
    pub resident_cloud:bool,
    pub approved_hardlinks:bool,
}
#[derive(Debug)]
pub struct StableUploadSource{source:StableSource}
impl StableUploadSource{
    pub fn open(path:&Path)->Result<Self>{
        Self::open_with(path,StableSource::open)
    }
    /// Shared admission selection. Callers have already resolved/authorized
    /// the ordinary workspace pathname. Special sources must additionally
    /// pass their exact physical root/ownership policy, without fallback.
    #[doc(hidden)] pub fn open_workspace(path:&Path,root:&Path,policy:WorkspaceSourcePolicy)->Result<Self>{
        if crate::cloud_native::is_placeholder(path){
            if !policy.resident_cloud{return Err(UploadSourceError::Unknown("resident placeholder admission not enabled".into()));}
            return Self::open_qualified_resident_placeholder(path,root);
        }
        if policy.approved_hardlinks&&crate::links::is_approved_hardlink(path,root){
            return Self::open_approved_hardlink(path,root);
        }
        Self::open(path)
    }
    /// Exact current logical source on a no-body/subset precommit path.
    /// Expected digest originates from the trusted local entry/manifest, not
    /// a metadata-only observation. Reuses the actual independent readback.
    #[doc(hidden)] pub fn verify_expected_entry(&self,entry:&crate::model::Entry)->Result<()>{
        if entry.kind!="file"||!entry.valid(){return Err(UploadSourceError::Unknown("invalid expected upload entry".into()));}
        let digest=blake3::Hash::from_hex(&entry.hash).map_err(|_|UploadSourceError::Unknown("expected upload digest invalid".into()))?;
        self.verify_no_body_content(ContentDigest::new(entry.size,digest))
    }
    pub fn open_approved_hardlink(path:&Path,workspace_root:&Path)->Result<Self>{
        let root=workspace_root.to_path_buf();
        Self::open_with(path,move |p|{
            let root=root.clone();
            StableSource::open_special(p,SpecialKind::ApprovedHardlink,move |_,path,_|{
                if crate::links::is_approved_hardlink(path,&root){Ok(())}else{Err(UploadSourceError::Changed)}
            })
        })
    }
    pub fn open_qualified_resident_placeholder(path:&Path,workspace_root:&Path)->Result<Self>{
        let root=workspace_root.to_path_buf();
        Self::open_with(path,move |p|{
            let root=root.clone();
            StableSource::open_special(p,SpecialKind::ResidentCloud,move |file,path,size|check_cloud_scope(file,path,&root,size))
        })
    }
    fn open_with(path:&Path,open:impl Fn(&Path)->Result<StableSource>)->Result<Self>{
        let path=std::path::absolute(path).map_err(UploadSourceError::from)?;
        let observed=waiting_generation(&path);
        let admit=||{
            let result=open(&path);
            if matches!(&result,Err(UploadSourceError::Busy)){mark_waiting(&path);}
            result
        };
        let source=admit()?;
        // Healthy untracked paths must never trigger a Shell property write.
        // Orphan restart recovery with a matching persisted observation uses
        // resolve_observed_waiting, not an implicit clear on every open.
        if let Some(generation)=observed{
            let verified=source.verify_unchanged();
            if matches!(&verified,Err(UploadSourceError::Busy)){mark_waiting(&path);}
            verified?;
            if resolve_waiting(&path,Some(generation)){
                // Clearing our own exact -239 property can itself update
                // NTFS metadata/USN. Do that BEFORE capturing the final
                // source guard, rather than returning a self-invalidated one.
                let fresh=admit()?;
                let same=source.verify_same_admission_after_owned_metadata_change(&fresh);
                if matches!(&same,Err(UploadSourceError::Busy)){mark_waiting(&path);}
                same?;
                return Ok(Self{source:fresh});
            }
        }
        Ok(Self{source})
    }
    pub fn path(&self)->&Path{self.source.path()}
    pub fn len(&self)->u64{self.source.len()}
    pub fn is_empty(&self)->bool{self.source.is_empty()}
    pub fn legacy_file_key(&self)->&str{self.source.legacy_file_key()}
    #[inline] pub fn cached_ordinary_native_id(&self)->Option<String>{self.source.cached_ordinary_native_id()}
    pub fn modified_ns(&self)->u64{self.source.modified_ns()}
    pub fn open_reader(&self)->Result<File>{self.publish_busy(self.source.open_reader())}
    pub fn verify_unchanged(&self)->Result<()>{self.publish_busy(self.source.verify_unchanged())}
    /// Short final incoming local destructive-rename fence. Never a
    /// body-transfer lock or an implicit upload badge on an incoming replacement.
    pub fn acquire_replacement_write_fence(&self)->Result<ReplacementWriteFence<'_>>{self.source.acquire_replacement_write_fence()}
    pub fn verify_identity_only(&self)->Result<()>{self.source.verify_identity_only()}
    pub fn verify_consumed_content(&self,mode:ContentProofMode,witness:ActualConsumedContent)->Result<()>{self.publish_busy(self.source.verify_consumed_content(mode,witness))}
    pub fn verify_no_body_content(&self,expected:ContentDigest)->Result<()>{self.publish_busy(self.source.verify_no_body_content(expected))}
    /// Thin reference for a protocol adapter that must own and independently
    /// verify a native source-generation witness on the admitted object.
    #[doc(hidden)] #[inline] pub fn shared_source(&self)->&StableSource{&self.source}
    pub fn generation_fingerprint(&self)->Result<String>{self.publish_busy(self.source.generation_fingerprint())}
    pub fn generation_token(&self)->Result<SourceGenerationToken>{self.publish_busy(self.source.generation_token())}
    pub fn verify_generation_content(&self,token:&SourceGenerationToken,expected:ContentDigest)->Result<()>{self.publish_busy(self.source.verify_generation_content(token,expected))}
    fn publish_busy<T>(&self,result:Result<T>)->Result<T>{
        if matches!(result,Err(UploadSourceError::Busy)){mark_waiting(self.path());}
        result
    }
}
#[cfg(windows)]
fn check_cloud_scope(file:&File,path:&Path,root:&Path,size:u64)->Result<()>{
    use std::{ffi::OsString,os::windows::{ffi::OsStringExt,io::AsRawHandle}};
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    if !crate::cloud_native::owned_root(root).map_err(|e|UploadSourceError::Unknown(format!("CFAPI root: {e}")))? {
        return Err(UploadSourceError::Changed);
    }
    // Scope binds the physical leaf (not a lexical path through a junction)
    // to the same owned sync root. A foreign nested target is not admitted.
    let root=std::fs::canonicalize(root).map_err(UploadSourceError::from)?;
    let mut buf=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle() as _,buf.as_mut_ptr(),buf.len() as u32,0)} as usize;
    if n==0||n>=buf.len(){return Err(UploadSourceError::Unknown("cannot verify physical CFAPI source path".into()))}
    let physical=PathBuf::from(OsString::from_wide(&buf[..n]));
    if physical==root||!physical.starts_with(&root){return Err(UploadSourceError::Changed)}
    if !crate::cloud_native::qualified_resident_upload_placeholder(path,size)
        .map_err(|e|UploadSourceError::Unknown(format!("CFAPI resident source: {e}")))? {
        return Err(UploadSourceError::Unknown("unqualified or incomplete resident CFAPI source".into()));
    }
    Ok(())
}


#[cfg(not(windows))]
fn check_cloud_scope(_file:&File,_path:&Path,_root:&Path,_size:u64)->Result<()>{
    Err(UploadSourceError::Unknown("CFAPI resident source unsupported".into()))
}

#[cfg(all(test,windows))]
mod waiting_scan_tests{
    use super::*;
    #[test]
    fn tracked_scan_resolution_requires_real_current_identity_and_shared_access(){
        use std::{fs::OpenOptions,os::windows::fs::OpenOptionsExt};
        let d=tempfile::tempdir().unwrap();let path=d.path().join("synthetic-source.bin");
        std::fs::write(&path,b"source").unwrap();
        let initial=StableSource::open(&path).unwrap();let old_key=initial.legacy_file_key().to_owned();drop(initial);
        let held=OpenOptions::new().read(true).write(true).share_mode(0).open(&path).unwrap();
        assert!(matches!(StableUploadSource::open(&path),Err(UploadSourceError::Busy)));
        assert!(has_waiting_scan(&path));scan_resolved(&path,&old_key,6);assert!(has_waiting_scan(&path));drop(held);
        std::fs::rename(&path,d.path().join("old-synthetic-source.bin")).unwrap();
        std::fs::write(&path,b"source").unwrap();
        let current=StableSource::open(&path).unwrap();let new_key=current.legacy_file_key().to_owned();assert_ne!(old_key,new_key);drop(current);
        scan_resolved(&path,&old_key,6);assert!(has_waiting_scan(&path));
        // A newer Busy notification racing an earlier successful observation
        // must not be erased by the earlier observation on the same path.
        let stale=waiting_generation(&scan_key(&path));mark_waiting(&path);
        resolve_waiting(&path,stale);assert!(has_waiting_scan(&path));
        scan_resolved(&path,&new_key,6);assert!(!has_waiting_scan(&path));
    }
    #[test]
    fn restart_badge_probe_only_recognises_the_legacy_waiting_resource(){
        assert!(legacy_waiting_badge(2,"等待文件锁释放","CloudSyncDesktop.exe,-239"));
        assert!(legacy_waiting_badge(2,"Waiting for file lock to be released",r"C:\CloudSyncDesktop.exe,-239"));
        assert!(!legacy_waiting_badge(2,"Waiting for file lock to be released / 等待文件锁释放","CloudSyncDesktop.exe,-239"));
        assert!(!legacy_waiting_badge(2,"等待文件锁释放","CloudSyncDesktop.exe,-233"));
        assert!(!legacy_waiting_badge(1,"等待文件锁释放","CloudSyncDesktop.exe,-239"));
    }
}
