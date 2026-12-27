//! Per-user desktop workspace registry, used for Shell commands and safe removal.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{fs::{self,File,OpenOptions},io::Write,path::{Path,PathBuf}};

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Registration{
    pub profile:String,pub root:PathBuf,pub state:PathBuf,pub mode:String,pub cloud:bool,
    root_id:String,state_id:String,
    #[serde(default,skip_serializing_if="is_false")]
    retired:bool,
    #[serde(default,skip_serializing_if="is_false")]
    cleanup_pending:bool,
}
fn request_exclusion_refresh(state:&Path)->Result<()>{
    let signal=state.join("sync.request");
    fn ordinary_marker(path:&Path)->Result<bool>{
        match fs::symlink_metadata(path){
            Ok(meta)=>{
                ensure!(meta.file_type().is_file(),"refresh marker is not an ordinary file");
                #[cfg(windows)]{
                    use std::os::windows::fs::MetadataExt;
                    ensure!(meta.file_attributes()&0x00441400==0,"refresh marker is not ordinary");
                }
                Ok(true)
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
            Err(e)=>Err(e.into()),
        }
    }
    if ordinary_marker(&signal)?{return Ok(())}
    let mut tmp=tempfile::NamedTempFile::new_in(state)?;
    tmp.write_all(b"1\n")?;tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(&signal){
        Ok(_)=>Ok(()),
        Err(e)=>{
            // Existing ordinary marker requests the same level-triggered wake.
            // Never replace an unknown entry or repeat the rule mutation.
            if ordinary_marker(&signal)?{Ok(())}else{Err(e.error.into())}
        }
    }
}
#[derive(Debug,Serialize)]
pub struct Selection{pub workspace:Registration,pub relative:String,pub excluded:bool,pub repository_path:String}
/// Report only committed rule state and requested (not acknowledged) refresh.
#[derive(Debug,Serialize)]
pub struct ExclusionReport{pub schema:u8,pub rule_committed:bool,pub refresh_requested:bool,pub effective_excluded:Option<bool>}
pub struct Registry{directory:PathBuf}
// Diagnostic build only; lexical smoke shape gates fixed labels, never authority.
// The actual retirement still runs every existing identity/lock/registration check.
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
thread_local!{
    static RETIRE_FAILURE_STAGE:std::cell::Cell<Option<&'static str>>=const{std::cell::Cell::new(None)};
    static RETIRE_CF_HRESULT:std::cell::Cell<Option<u32>>=const{std::cell::Cell::new(None)};
    static RETIRE_CF_HANDLE_BASIC:std::cell::Cell<Option<(&'static str,Option<u32>)>>=const{std::cell::Cell::new(None)};
}
macro_rules! retire_failure_stage{
    ($label:literal)=>{
        #[cfg(all(windows,feature="owned-retirement-diagnostic"))]
        RETIRE_FAILURE_STAGE.with(|s|if s.get().is_some(){
            s.set(Some($label));RETIRE_CF_HRESULT.with(|h|h.set(None));
            RETIRE_CF_HANDLE_BASIC.with(|h|h.set(None));
        });
    }
}
// Only classify existing results for the exact already-armed smoke stage.
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
pub(crate) fn retire_cf_absence_result(result:&Result<i32>){
    let label=match result{Ok(0)=>return,Ok(_)=>"cf_absence_not_proven",Err(_)=>"cf_query_failed"};
    RETIRE_FAILURE_STAGE.with(|s|if s.get()==Some("cloud_shell_absence"){s.set(Some(label))});
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
pub(crate) fn retire_cf_absence_origin(result:&Result<i32>,origin:i32,raw:i32){
    if result.is_ok(){return retire_cf_absence_result(result);}
    RETIRE_FAILURE_STAGE.with(|s|if s.get()==Some("cloud_shell_absence"){
        let label=match origin{
            1=>"cf_root_open_failed",
            2=>"cf_root_attributes_failed",
            3=>"cf_api_query_failed",
            _=>"cf_query_failed",
        };
        s.set(Some(label));
        // Numeric HRESULT only, never any error text, path, SID or identity.
        RETIRE_CF_HRESULT.with(|h|h.set((raw<0).then_some(raw as u32)));
    });
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
pub(crate) fn retire_cf_handle_probe_armed()->bool{
    RETIRE_FAILURE_STAGE.with(|s|s.get()==Some("cloud_shell_absence"))
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
pub(crate) fn retire_cf_handle_basic(status:i32,raw:i32){
    if !RETIRE_FAILURE_STAGE.with(|s|s.get()==Some("cf_api_query_failed"))||
       !RETIRE_CF_HRESULT.with(|h|h.get()==Some(0x80070001)){return;}
    let observation=match (status,raw){
        (1,r) if r<0=>Some(("failed",Some(r as u32))),
        (2,r) if r>=0=>Some(("invalid_shape",None)),
        (3,0)=>Some(("same_root",None)),
        (4,0)=>Some(("containing_root",None)),
        _=>None,
    };
    RETIRE_CF_HANDLE_BASIC.with(|h|h.set(observation));
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
pub(crate) fn retire_shell_absence_result(result:&Result<bool>){
    let label=match result{Ok(false)=>return,Ok(true)=>"shell_mapping_present",Err(_)=>"shell_query_failed"};
    RETIRE_FAILURE_STAGE.with(|s|if s.get()==Some("cloud_shell_absence"){s.set(Some(label))});
}
#[cfg(all(test,windows,feature="owned-retirement-diagnostic"))]
#[test]
fn owned_retire_absence_labels_only_refine_current_stage(){
    RETIRE_FAILURE_STAGE.with(|s|assert!(s.get().is_none()));
    retire_cf_absence_origin(&Err(anyhow::anyhow!("synthetic")),3,0x80070005u32 as i32);
    RETIRE_FAILURE_STAGE.with(|s|assert!(s.get().is_none()));
    RETIRE_CF_HRESULT.with(|h|assert!(h.get().is_none()));
    let _trace=RetireFailureTrace::begin(true);
    retire_failure_stage!("plain_tree");
    retire_cf_absence_result(&Ok(1));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("plain_tree")));
    retire_cf_absence_origin(&Err(anyhow::anyhow!("synthetic")),1,0x80070005u32 as i32);
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("plain_tree")));
    RETIRE_CF_HRESULT.with(|h|assert!(h.get().is_none()));
    retire_failure_stage!("cloud_shell_absence");
    retire_cf_absence_result(&Ok(0));
    retire_shell_absence_result(&Ok(false));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("cloud_shell_absence")));
    retire_cf_absence_result(&Ok(1));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("cf_absence_not_proven")));
    retire_failure_stage!("cloud_shell_absence");
    retire_cf_absence_result(&Err(anyhow::anyhow!("synthetic")));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("cf_query_failed")));
    for (origin,label) in [(1,"cf_root_open_failed"),(2,"cf_root_attributes_failed"),(3,"cf_api_query_failed"),(9,"cf_query_failed")]{
        retire_failure_stage!("cloud_shell_absence");
        retire_cf_absence_origin(&Err(anyhow::anyhow!("synthetic")),origin,0x80070005u32 as i32);
        RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some(label)));
        RETIRE_CF_HRESULT.with(|h|assert_eq!(h.get(),Some(0x80070005)));
    }
    retire_failure_stage!("cloud_shell_absence");
    RETIRE_CF_HRESULT.with(|h|assert!(h.get().is_none()));
    retire_cf_absence_origin(&Ok(1),3,1);
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("cf_absence_not_proven")));
    RETIRE_CF_HRESULT.with(|h|assert!(h.get().is_none()));
    retire_failure_stage!("cloud_shell_absence");
    retire_shell_absence_result(&Ok(true));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("shell_mapping_present")));
    retire_failure_stage!("cloud_shell_absence");
    retire_shell_absence_result(&Err(anyhow::anyhow!("synthetic")));
    RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("shell_query_failed")));
}
#[cfg(all(test,windows,feature="owned-retirement-diagnostic"))]
#[test]
fn owned_retire_handle_basic_never_changes_original_failure(){
    assert!(!retire_cf_handle_probe_armed());
    retire_cf_handle_basic(3,0);
    RETIRE_CF_HANDLE_BASIC.with(|h|assert!(h.get().is_none()));
    let _trace=RetireFailureTrace::begin(true);
    retire_failure_stage!("cloud_shell_absence");
    assert!(retire_cf_handle_probe_armed());
    let failure=Err(anyhow::anyhow!("synthetic original"));
    retire_cf_absence_origin(&failure,3,0x80070001u32 as i32);
    assert!(!retire_cf_handle_probe_armed());
    for (status,raw,expected) in [
        (1,0x80070001u32 as i32,Some(("failed",Some(0x80070001)))),
        (2,0,Some(("invalid_shape",None))),(3,0,Some(("same_root",None))),
        (4,0,Some(("containing_root",None))),(3,1,None),(1,0,None),
    ]{
        retire_cf_handle_basic(status,raw);
        RETIRE_CF_HANDLE_BASIC.with(|h|assert_eq!(h.get(),expected));
        RETIRE_FAILURE_STAGE.with(|s|assert_eq!(s.get(),Some("cf_api_query_failed")));
        RETIRE_CF_HRESULT.with(|h|assert_eq!(h.get(),Some(0x80070001)));
        assert!(failure.is_err());
    }
    retire_failure_stage!("cloud_shell_absence");
    retire_cf_absence_origin(&failure,3,0x80070005u32 as i32);
    retire_cf_handle_basic(3,0);
    RETIRE_CF_HANDLE_BASIC.with(|h|assert!(h.get().is_none()));
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
fn owned_retire_diagnostic_shape(directory:&Path,profile:&str,root:&Path,state:&Path)->bool{
    let hex32=|s:&str|s.len()==32&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c));
    let Some(id)=profile.strip_prefix("smoke-") else{return false};
    if !hex32(id)||!root.is_absolute()||!state.is_absolute(){return false}
    let Some(scope)=directory.parent().and_then(Path::parent) else{return false};
    if directory!=scope.join("CloudSync").join("Workspaces")||scope.file_name().and_then(|s|s.to_str())!=Some(format!("cloudsync-{profile}").as_str()){return false}
    let Some(outer)=scope.parent().and_then(Path::file_name).and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("cs-retirement-ui-")) else{return false};
    if !hex32(outer){return false}
    let Some(parent)=root.parent() else{return false};
    if state.parent()!=Some(parent)||parent.parent()!=Some(scope)||root!=parent.join("client-root")||state!=parent.join("client-state"){return false}
    parent.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("cloudsync-wizard-smoke-"))
        .is_some_and(|s|!s.is_empty()&&s.len()<=10&&s.bytes().all(|c|c.is_ascii_digit()))
}
#[cfg(all(test,windows,feature="owned-retirement-diagnostic"))]
#[test]
fn owned_retire_diagnostic_shape_is_exact_fixture_only(){
    let outer=Path::new(r"C:\fixture\cs-retirement-ui-0123456789abcdef0123456789abcdef");
    let profile="smoke-abcdef0123456789abcdef0123456789";
    let scope=outer.join(format!("cloudsync-{profile}"));
    let directory=scope.join("CloudSync").join("Workspaces");
    let parent=scope.join("cloudsync-wizard-smoke-1234");
    let root=parent.join("client-root");let state=parent.join("client-state");
    assert!(owned_retire_diagnostic_shape(&directory,profile,&root,&state));
    assert!(!owned_retire_diagnostic_shape(&directory,"ordinary",&root,&state));
    assert!(!owned_retire_diagnostic_shape(&directory,profile,&root,&parent.join("other")));
    assert!(!owned_retire_diagnostic_shape(&directory,profile,&root,&scope.join("client-state")));
    assert!(!owned_retire_diagnostic_shape(&outer.join("CloudSync").join("Workspaces"),profile,&root,&state));
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
struct RetireFailureTrace(Option<&'static str>,Option<u32>,Option<(&'static str,Option<u32>)>);
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
impl RetireFailureTrace{
    fn begin(enabled:bool)->Self{Self(RETIRE_FAILURE_STAGE.with(|s|s.replace(enabled.then_some("retire_entry"))),
        RETIRE_CF_HRESULT.with(|h|h.replace(None)),
        RETIRE_CF_HANDLE_BASIC.with(|h|h.replace(None)))}
    fn finish(&self,result:&Result<()>){
        if result.is_err(){RETIRE_FAILURE_STAGE.with(|s|if let Some(stage)=s.get(){
            let _=writeln!(std::io::stderr().lock(),"OWNED_RETIRE_FAILURE stage={stage}");
            if matches!(stage,"cf_root_open_failed"|"cf_root_attributes_failed"|"cf_api_query_failed"|"cf_query_failed"){
                RETIRE_CF_HRESULT.with(|h|if let Some(code)=h.get(){
                    let _=writeln!(std::io::stderr().lock(),"OWNED_RETIRE_CF_HRESULT code=0x{code:08X}");
                });
            }
            if stage=="cf_api_query_failed"&&RETIRE_CF_HRESULT.with(|h|h.get()==Some(0x80070001)){
                RETIRE_CF_HANDLE_BASIC.with(|h|if let Some((label,code))=h.get(){
                    if let Some(code)=code{
                        let _=writeln!(std::io::stderr().lock(),"OWNED_RETIRE_CF_HANDLE_BASIC status={label} hresult=0x{code:08X}");
                    }else{
                        let _=writeln!(std::io::stderr().lock(),"OWNED_RETIRE_CF_HANDLE_BASIC status={label} hresult=none");
                    }
                });
            }
        });}
    }
}
#[cfg(all(windows,feature="owned-retirement-diagnostic"))]
impl Drop for RetireFailureTrace{fn drop(&mut self){RETIRE_FAILURE_STAGE.with(|s|s.set(self.0));RETIRE_CF_HRESULT.with(|h|h.set(self.1));RETIRE_CF_HANDLE_BASIC.with(|h|h.set(self.2));}}
#[cfg(windows)]
pub struct RecoveryTarget{path:PathBuf,parent_id:String}
#[cfg(windows)]
impl RecoveryTarget{
    pub fn path(&self)->&Path{&self.path}
    pub fn parent_id(&self)->&str{&self.parent_id}
}
/// In-memory reservation; dropping it leaves prior registrations unchanged.
pub struct PendingDirectRegistration{registry:Registry,record:Registration,_lock:File}
impl PendingDirectRegistration{
    pub fn commit(self,direct:&crate::direct::Direct)->Result<()>{
        let (root,state)=direct.registration_paths()?;
        ensure!(root==self.record.root&&state==self.record.state
            &&identity(root)?==self.record.root_id&&identity(state)?==self.record.state_id,"Direct registration identity changed");
        self.registry.save(&self.record)
    }
}
impl Registration{
    /// Stable directory identity used by the desktop binary IPC contract.
    pub fn root_id(&self)->&str{&self.root_id}
    pub fn state_id(&self)->&str{&self.state_id}
    pub fn is_retired(&self)->bool{self.retired}
    pub fn cleanup_pending(&self)->bool{self.cleanup_pending}
}
fn is_false(value:&bool)->bool{!*value}
fn valid_profile(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'-')}
fn identity(p:&Path)->Result<String>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"workspace directory is invalid");
    let id=crate::model::file_key(p,&m);
    ensure!(!id.is_empty(),"cannot identify workspace directory");Ok(id)
}
fn overlap(a:&Path,b:&Path)->bool{
    // canonical paths normally preserve on-disk casing. Windows also compares
    // case-insensitively to catch roots entered with alternate casing.
    #[cfg(windows)]
    {
        let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();
        let a=Path::new(&a);let b=Path::new(&b);a.starts_with(b)||b.starts_with(a)
    }
    #[cfg(not(windows))]
    {a.starts_with(b)||b.starts_with(a)}
}
// A rename changes the canonical path but preserves the directory identity.
// Check ancestors too, so a new profile cannot adopt a subtree of a moved
// workspace or index. A proposed index can have a not-yet-created suffix.
fn check_unclaimed(records:&[Registration],except:Option<&str>,path:&Path)->Result<()>{
    let other=||records.iter().filter(|r|Some(r.profile.as_str())!=except);
    if other().next().is_none(){return Ok(())}
    let path=crate::model::proposed_path(path)?;
    for old in other(){
        ensure!(!overlap(&path,&old.root)&&!overlap(&path,&old.state),
            "workspace or index overlaps desktop profile {}",old.profile);
    }
    let mut existing=false;
    for ancestor in path.ancestors(){
        if !existing&&!ancestor.try_exists()?{continue}
        existing=true;
        let id=identity(ancestor)?;
        for old in other(){
            ensure!(id!=old.root_id&&id!=old.state_id,
                "workspace or index overlaps desktop profile {}",old.profile);
        }
    }
    ensure!(existing,"workspace parent unavailable");
    Ok(())
}
#[cfg(windows)]
pub(crate) struct DetachLocks {
    held: Vec<File>,
    pub(crate) unstarted: bool,
}

impl Registry{
    pub fn user()->Result<Self>{
        let directory=std::env::var_os("LOCALAPPDATA").context("desktop workspace directory unavailable")?;
        Ok(Self{directory:PathBuf::from(directory).join("CloudSync").join("Workspaces")})
    }
    // Background status checks can overlap a new primary agent. Retry only
    // contention on this short registry operation, never a live profile lease.
    fn wait_registry_lock(f:&File,shared:bool)->Result<()>{
        let started=std::time::Instant::now();
        loop {
            let result=if shared{fs2::FileExt::try_lock_shared(f)}else{fs2::FileExt::try_lock_exclusive(f)};
            match result{
                Ok(())=>break,
                Err(e) if (e.kind()==std::io::ErrorKind::WouldBlock||e.raw_os_error().is_some_and(|v|Some(v)==fs2::lock_contended_error().raw_os_error()))&&started.elapsed()<std::time::Duration::from_secs(2)=>{
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e)=>return Err(e).context("workspace registry is busy or unavailable; retry"),
            }
        }
        Ok(())
    }
    fn lock(&self)->Result<File>{
        fs::create_dir_all(&self.directory)?;
        ensure!(!fs::symlink_metadata(&self.directory)?.file_type().is_symlink(),"invalid registry directory");
        let p=self.directory.join("registry.lock");
        if let Ok(m)=fs::symlink_metadata(&p){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid registry lock");}
        let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(p)?;
        Self::wait_registry_lock(&f,false)?;
        Ok(f)
    }
    fn list_unlocked(&self)->Result<Vec<Registration>>{
        let mut out=Vec::new();
        for p in fs::read_dir(&self.directory)?{
            let p=p?;let path=p.path();
            if path.extension().and_then(|v|v.to_str())!=Some("json"){continue}
            let m=p.metadata()?;ensure!(p.file_type()?.is_file()&&m.len()<=65536,"invalid workspace record");
            let v:Registration=serde_json::from_reader(File::open(&path)?)?;
            ensure!(valid_profile(&v.profile)&&path.file_stem().and_then(|s|s.to_str())==Some(&v.profile),"invalid profile record");
        ensure!(matches!(v.mode.as_str(),"native"|"direct"|"restic"|"wps"),"invalid profile mode");
            out.push(v);
        }
        Ok(out)
    }
    pub fn list(&self)->Result<Vec<Registration>>{let _lock=self.lock()?;self.list_unlocked()}

    // Keep this lease for the entire desktop agent/editor lifetime, and use
    // the same lease for retirement. No wait while holding the registry lock.
    fn retirement_registry_lock(&self)->Result<File>{
        let ordinary=|m:fs::Metadata|->Result<()>{
            ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid registry directory");
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid registry directory");}
            Ok(())
        };
        match fs::symlink_metadata(&self.directory){
            Ok(m)=>ordinary(m)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>fs::create_dir_all(&self.directory)?,
            Err(e)=>return Err(e.into()),
        }
        ordinary(fs::symlink_metadata(&self.directory)?)?;
        let path=self.directory.join("registry.lock");
        match fs::symlink_metadata(&path){
            Ok(m)=>{
                ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"invalid registry lock");
                #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid registry lock");}
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
        let mut options=OpenOptions::new();options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&path)?;
        let m=lock.metadata()?;ensure!(m.is_file()&&m.len()==0,"invalid opened registry lock");
        #[cfg(windows)] Self::qualify_lock_handle(&lock)?;
        Self::wait_registry_lock(&lock,false)?;
        Ok(lock)
    }
    fn profile_lock(&self,profile:&str,auxiliary:bool,exclusive:bool)->Result<File>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let _registry=self.retirement_registry_lock()?;
        self.profile_lock_under_registry(profile,auxiliary,exclusive)
    }
    fn profile_lock_under_registry(&self,profile:&str,auxiliary:bool,exclusive:bool)->Result<File>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let directory=fs::symlink_metadata(&self.directory)?;
        ensure!(directory.is_dir()&&!directory.file_type().is_symlink(),"invalid registry directory");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(directory.file_attributes()&0x400==0,"invalid registry directory");}
        let path=self.directory.join(format!("{}-{profile}.lock",if auxiliary{"auxiliary"}else{"lifecycle"}));
        if let Ok(m)=fs::symlink_metadata(&path){
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"invalid profile lifecycle lock");
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid profile lifecycle lock");}
        }
        let mut options=OpenOptions::new();options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&path)?;
        let m=lock.metadata()?;
        ensure!(m.is_file()&&m.len()==0,"invalid opened profile lifecycle lock");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid opened profile lifecycle lock");}
        #[cfg(windows)] Self::qualify_lock_handle(&lock)?;
        (if exclusive{fs2::FileExt::try_lock_exclusive(&lock)}else{fs2::FileExt::try_lock_shared(&lock)}).context("workspace agent, helper or maintenance is active")?;
        Ok(lock)
    }
    pub fn admit_desktop_profile(&self,profile:&str)->Result<File>{
        let lease=self.profile_lock(profile,false,true)?;
        ensure!(matches!(self.retirement_status(profile)?,"active"|"unregistered"),"workspace is retired or cleanup pending; original binding and index are retained");
        Ok(lease)
    }
    pub fn admit_desktop_auxiliary(&self,profile:&str)->Result<File>{
        let lease=self.profile_lock(profile,true,false)?;
        ensure!(matches!(self.retirement_status(profile)?,"active"|"unregistered"),"workspace is retired or cleanup pending; original binding and index are retained");
        Ok(lease)
    }
    #[cfg(windows)]
    fn qualify_lock_handle(file:&File)->Result<()>{
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0
            &&info.dwFileAttributes&0x410==0&&info.nNumberOfLinks==1
            &&info.dwVolumeSerialNumber!=0&&(info.nFileIndexHigh!=0||info.nFileIndexLow!=0)
            &&info.nFileSizeHigh==0&&info.nFileSizeLow==0,"invalid ordinary single-link lock");
        Ok(())
    }
    #[cfg(windows)]
    fn existing_workspace_locks(record:&Registration)->Result<Vec<File>>{
        let retained=Self::lock_existing_pair(&record.root,&record.state)?;
        if record.mode=="wps"{crate::wps::sync::check_removal_journals(&record.state)?;}
        Ok(retained)
    }
    // Registration precedes Workspace::open. A failed first launch may
    // have no lock files at all. Only permit a read-only plain-tree check
    // in that case, never start a provider or revert a placeholder.
    #[cfg(windows)]
    pub(crate) fn lock_detach_pair(root:&Path,state:&Path)->Result<DetachLocks>{
        for path in [root.join(crate::model::WORK).join("instance.lock"),state.join("instance.lock")]{
            match fs::symlink_metadata(path){
                Ok(_)=>return Ok(DetachLocks{held:Self::lock_existing_pair(root,state)?,unstarted:false}),
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        let held=crate::model::hold_unstarted_layout(root,state)?;
        crate::cloud::ensure_retirement_unregistered_root(root)?;
        crate::cloud::ensure_plain_tree(root)?;
        // Scanning a large ordinary tree can take time. Recheck that no
        // instance or database appeared while the scan was in progress.
        crate::model::hold_unstarted_layout(root,state)?;
        Ok(DetachLocks{held,unstarted:true})
    }
    // Lock the same existing files as Workspace::open without creating a
    // missing index or accepting a renamed/replaced lock during maintenance.
    #[cfg(windows)]
    fn lock_existing_pair(root:&Path,state:&Path)->Result<Vec<File>>{
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
        let work=root.join(crate::model::WORK);
        for directory in [root,state,work.as_path()]{
            let m=fs::symlink_metadata(directory)?;
            // Cloud Filter marks its registered root as a reparse point.
            // Only accept the exact provider-owned root, never a nested
            // placeholder, junction, or reparse point in either metadata path.
            let ordinary=m.file_attributes()&0x400==0;
            ensure!(m.is_dir()&&!m.file_type().is_symlink()&&directory.canonicalize()?==directory
                &&(ordinary||(directory==root&&crate::cloud::owned_root(root)?)),
                "workspace metadata directory is unavailable or replaced");
        }
        let mut retained=Vec::new();
        for path in [work.join("instance.lock"),state.join("instance.lock")]{
            let m=fs::symlink_metadata(&path)?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0&&m.len()==0,
                "workspace lock is missing or invalid; original binding retained");
            let file=OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
            Self::qualify_lock_handle(&file)?;
            fs2::FileExt::try_lock_exclusive(&file).context("workspace or index is active")?;
            retained.push(file);
        }
        Ok(retained)
    }
    fn read_registry_snapshot(&self)->Result<Vec<Registration>>{
        match fs::symlink_metadata(&self.directory){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),
            Err(e)=>return Err(e.into()),
            Ok(m)=>{
                ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid registry directory");
                #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid registry directory");}
            }
        }
        let path=self.directory.join("registry.lock");
        match fs::symlink_metadata(&path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                ensure!(fs::read_dir(&self.directory)?.next().transpose()?.is_none(),"unqualified registry; retained");
                return Ok(Vec::new())
            }
            Err(e)=>return Err(e.into()),
            Ok(m)=>{
                ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"invalid registry lock");
                #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid registry lock");}
            }
        }
        let mut options=OpenOptions::new();options.read(true);
        #[cfg(windows)] {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&path)?;
        let meta=lock.metadata()?;ensure!(meta.is_file()&&meta.len()==0,"invalid opened registry lock");
        #[cfg(windows)] Self::qualify_lock_handle(&lock)?;
        Self::wait_registry_lock(&lock,true)?;
        self.list_unlocked()
    }
    /// Desktop preflight. Never create a registry, index, lock or marker.
    pub fn check_reconnect(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let records=self.read_registry_snapshot()?;
        let root=root.canonicalize()?;
        Self::check_pair(&records,profile,&root,state)
    }
    fn check_pair(records:&[Registration],profile:&str,root:&Path,state:&Path)->Result<()>{
        check_unclaimed(records,Some(profile),root)?;
        check_unclaimed(records,Some(profile),state)?;
        let Some(old)=records.iter().find(|r|r.profile==profile) else{return Ok(())};
        ensure!(!old.retired,"workspace is retired; original binding and index are retained");
        let same_root=identity(root)?==old.root_id;
        let same_state=match fs::symlink_metadata(state){
            Ok(_)=>identity(&state.canonicalize()?)?==old.state_id,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
            Err(e)=>return Err(e.into()),
        };
        // Moving either directory preserves its identity. A fresh pair must
        // not take over an old path or reuse just one half of a binding.
        if same_root&&same_state{return Ok(())}
        ensure!(!old.cloud&&!same_root&&!same_state,
            "workspace or index identity changed; reconnect the original directory pair");
        let prior=std::slice::from_ref(old);
        check_unclaimed(prior,None,root)?;
        check_unclaimed(prior,None,state)
    }
    pub fn retirement_status(&self,profile:&str)->Result<&'static str>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        Ok(match self.read_registry_snapshot()?.into_iter().find(|r|r.profile==profile){
            Some(r) if r.retired&&r.cleanup_pending=>"retired_pending",
            Some(r) if r.retired=>"retired",Some(_)=>"active",None=>"unregistered",
        })
    }
    fn retire_with<T>(&self,profile:&str,root:&Path,state:&Path,qualify:impl FnOnce(&Registration)->Result<T>)->Result<()>{
        self.retire_with_policy(profile,root,state,false,qualify)
    }
    fn retire_with_policy<T>(&self,profile:&str,root:&Path,state:&Path,allow_cloud_pending:bool,qualify:impl FnOnce(&Registration)->Result<T>)->Result<()>{
        retire_failure_stage!("primary_lease");
        let _lease=self.profile_lock(profile,false,true)?;
        retire_failure_stage!("auxiliary_lease");
        let _auxiliary=self.profile_lock(profile,true,true)?;
        retire_failure_stage!("registry_lock");
        let _lock=self.retirement_registry_lock()?;
        retire_failure_stage!("registration_lookup");
        let mut record=self.list_unlocked()?.into_iter().find(|r|r.profile==profile).context("workspace registration not found")?;
        retire_failure_stage!("registration_state");
        ensure!(!record.retired,"workspace is already retired; query status");
        ensure!(!record.cloud||allow_cloud_pending,"keep local files and detach the Files On-Demand workspace first");
        retire_failure_stage!("original_binding");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,
            "workspace or index binding changed; original registration retained");
        retire_failure_stage!("qualification");
        let _qualification=qualify(&record)?;
        retire_failure_stage!("final_binding");
        ensure!(identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,
            "workspace or index binding changed; original registration retained");
        retire_failure_stage!("save_registration");
        record.retired=true;record.cleanup_pending=record.cloud;
        // Never delete this record: it remains a binding barrier even after
        // disappearing from shell lookup / the normal profile list in UI.
        self.save(&record)
    }
    #[cfg(windows)]
    fn qualify_preserved_tree(record:&Registration)->Result<Vec<File>>{
        retire_failure_stage!("expose_placeholders");
        crate::cloud::expose_placeholders()?;
        retire_failure_stage!("workspace_pair_lock");
        let locks=Self::lock_detach_pair(&record.root,&record.state)?;
        if locks.unstarted{
            retire_failure_stage!("unstarted_mode");
            // Direct publishes its registration only after successful open.
            ensure!(matches!(record.mode.as_str(),"native"|"wps"|"restic"),
                "registered workspace has lost its instance locks");
        }else{
            retire_failure_stage!("cloud_shell_absence");
            crate::cloud::ensure_retirement_unregistered_root(&record.root)?;
            retire_failure_stage!("plain_tree");
            crate::cloud::ensure_plain_tree(&record.root)?;
        }
        retire_failure_stage!("wps_journals");
        if record.mode=="wps"{crate::wps::sync::check_removal_journals(&record.state)?;}
        Ok(locks.held)
    }
    #[cfg(windows)]
    pub fn retire_preserve(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        #[cfg(feature="owned-retirement-diagnostic")]
        let trace=RetireFailureTrace::begin(owned_retire_diagnostic_shape(&self.directory,profile,root,state));
        let result=self.retire_with(profile,root,state,|record|{
            // Conservative compatibility guard for older same-install agents.
            // Current primary agent admission is also fenced by the lease.
            retire_failure_stage!("native_idle_before");
            crate::cloud::check_workspace_retire_idle()?;
            let held=Self::qualify_preserved_tree(record)?;
            retire_failure_stage!("native_idle_after");
            crate::cloud::check_workspace_retire_idle()?;
            Ok(held)
        });
        #[cfg(feature="owned-retirement-diagnostic")]
        trace.finish(&result);
        result
    }
    #[cfg(windows)]
    pub fn retire_for_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        self.retire_with_policy(profile,root,state,true,|record|{
            ensure!(record.mode=="wps","local recovery currently supports WPS only");
            crate::cloud::check_workspace_retire_idle()?;
            let held=Self::existing_workspace_locks(record)?;
            crate::cloud::expose_placeholders()?;
            // Only root registration is checked. Special/untracked items in
            // an ordinary workspace are individually retained, not traversed.
            if record.cloud{
                ensure!(crate::cloud::owned_root(&record.root)?,"original Files-On-Demand root ownership is unavailable");
            }else{crate::cloud::ensure_retirement_unregistered_root(&record.root)?;}
            Ok(held)
        })
    }
    #[cfg(windows)]
    pub fn prepare_wps_recovery_target(&self,profile:&str,root:&Path,state:&Path,parent:&Path)->Result<RecoveryTarget>{
        let _lock=self.retirement_registry_lock()?;
        let records=self.list_unlocked()?;
        let record=records.iter().find(|r|r.profile==profile).context("workspace registration unavailable")?;
        ensure!(!record.retired&&record.mode=="wps","only active WPS currently supports recovery");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"workspace binding changed");
        ensure!(parent.is_absolute(),"choose an existing absolute local recovery parent");
        let parent=parent.canonicalize()?;
        crate::managed_local_security::ordinary(&parent,true)?;
        crate::managed_local_security::local_ntfs(&parent)?;
        let root_id=identity(&record.root)?;let parent_id=identity(&parent)?;
        ensure!(root_id.split_once(':').is_some_and(|(v,_)|!v.is_empty()&&parent_id.split_once(':').is_some_and(|(p,_)|p==v)),"choose recovery parent on the same local volume");
        let mut random=[0u8;16];getrandom::fill(&mut random)?;
        let leaf=format!("CloudSync-Recovery-{}",random.iter().map(|c|format!("{c:02x}")).collect::<String>());
        let target=parent.join(leaf);
        check_unclaimed(&records,None,&target).context("choose recovery folder outside every workspace and index")?;
        ensure!(!target.try_exists()?,"recovery scope collision");
        Ok(RecoveryTarget{path:target,parent_id})
    }
    #[cfg(windows)]
    pub fn run_retired_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path,
        recovery_target:&RecoveryTarget,action:impl FnOnce(&Registration,&RecoveryTarget)->Result<serde_json::Value>)->Result<serde_json::Value>{
        let _primary=self.profile_lock(profile,false,true)?;
        let _auxiliary=self.profile_lock(profile,true,true)?;
        let _registry=self.retirement_registry_lock()?;
        let records=self.list_unlocked()?;
        let record=records.iter().find(|r|r.profile==profile).context("retired workspace registration unavailable")?;
        ensure!(record.retired&&record.mode=="wps"&&record.cloud==record.cleanup_pending,"workspace is not retired WPS");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace or index changed");
        let _workspace=Self::existing_workspace_locks(record)?;
        crate::cloud::check_workspace_retire_idle()?;
        if record.cloud{
            ensure!(crate::cloud::owned_root(&record.root)?,"retired Files-On-Demand root ownership unavailable");
        }else{crate::cloud::ensure_retirement_unregistered_root(&record.root)?;}
        let parent=recovery_target.path().parent().context("recovery parent unavailable")?.canonicalize()?;
        let leaf=recovery_target.path().file_name().context("recovery leaf unavailable")?.to_str().context("invalid recovery name")?;
        let suffix=leaf.strip_prefix("CloudSync-Recovery-").context("invalid recovery name")?;
        ensure!(suffix.len()==32&&suffix.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f')),"invalid recovery name");
        let target=parent.join(leaf);
        ensure!(recovery_target.path()==target,"recovery parent changed");
        crate::managed_local_security::ordinary(&parent,true)?;
        crate::managed_local_security::local_ntfs(&parent)?;
        let root_id=identity(&record.root)?;let parent_id=identity(&parent)?;
        ensure!(parent_id==recovery_target.parent_id()&&root_id.split_once(':').is_some_and(|(v,_)|!v.is_empty()&&parent_id.split_once(':').is_some_and(|(p,_)|p==v)),"recovery parent physical identity or volume changed");
        check_unclaimed(&records,None,&target).context("choose recovery folder outside every workspace and index")?;
        ensure!(!target.try_exists()?,"recovery scope collision");
        match action(record,recovery_target){
            Ok(report)=>Ok(report),
            Err(_)=>Ok(serde_json::json!({"schema":1,"profile":profile,"status":if record.cleanup_pending{"retired_pending"}else{"retired_cleanup_unverified"},
                "moved_to_recovery":null,"retained":null,"unknown":null,"recovery_directory":null,"proposed_recovery_directory":target,
                "remote_mutations":false,"disk_space_freed":false,"remaining_cloud_registration":record.cloud})),
        }
    }
    #[cfg(windows)]
    pub fn finish_retired_wps_keep_local(&self,profile:&str,root:&Path,state:&Path,
        action:impl FnOnce(&Registration)->Result<()>)->Result<()>{
        let _primary=self.profile_lock(profile,false,true)?;
        let _auxiliary=self.profile_lock(profile,true,true)?;
        let _registry=self.retirement_registry_lock()?;
        let mut record=self.list_unlocked()?.into_iter().find(|r|r.profile==profile).context("pending retired workspace unavailable")?;
        ensure!(record.retired&&record.cleanup_pending&&record.cloud&&record.mode=="wps","workspace is not retired pending WPS");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace/index changed");
        let _workspace=Self::existing_workspace_locks(&record)?;
        crate::cloud::check_workspace_retire_idle()?;
        action(&record)?;
        crate::cloud::ensure_retirement_unregistered_root(&record.root)?;
        crate::cloud::ensure_plain_tree(&record.root)?;
        ensure!(identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace/index changed");
        record.cloud=false;record.cleanup_pending=false;self.save(&record)
    }
    fn reject_missing_direct_binding_unlocked(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let root=root.canonicalize()?;let root_id=identity(&root)?;
        let (state_path,state_id)=match fs::symlink_metadata(state){
            Ok(_)=>{let p=state.canonicalize()?;let id=identity(&p)?;(p,Some(id))},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(std::path::absolute(state)?,None),
            Err(e)=>return Err(e.into()),
        };
        for old in self.list_unlocked()?{
            if old.mode=="direct"&&(old.root_id==root_id||state_id.as_ref().is_some_and(|id|id==&old.state_id)
                ||(old.profile==profile&&(old.root==root||old.state==state_path))){
                anyhow::bail!("previous Direct workspace registration has no index; state retained; reconnect or recover the original index");
            }
        }
        Ok(())
    }
    /// Missing-index preflight must not create the registry, its lock, a new
    /// workspace record or metadata directory.
    pub fn check_direct_fresh(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        let m=match fs::symlink_metadata(&self.directory){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
        ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid registry directory");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"registry directory is a reparse point");}
        let p=self.directory.join("registry.lock");
        let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(fs::read_dir(&self.directory)?.next().transpose()?.is_none(),"existing registry has no coordination lock; retained");return Ok(())
        },Err(e)=>return Err(e.into())};
        ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid registry lock");
        let mut options=OpenOptions::new();options.read(true).write(true);
        #[cfg(windows)] {
            use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            ensure!(m.file_attributes()&0x400==0,"registry lock is a reparse point");
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&p)?;
        let m=lock.metadata()?;ensure!(m.is_file(),"invalid opened registry lock");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid opened registry lock");}
        fs2::FileExt::try_lock_exclusive(&lock).context("workspace registry is busy")?;
        self.reject_missing_direct_binding_unlocked(profile,root,state)?;
        let records=self.list_unlocked()?;
        ensure!(!records.iter().any(|r|r.profile==profile&&r.retired),"workspace is retired");
        check_unclaimed(&records,Some(profile),root)?;
        check_unclaimed(&records,Some(profile),state)
    }
    /// Hold the existing registry serialization and check all bindings before
    /// a genuine Direct connection. Do not publish a registration on failure.
    pub fn begin_direct_registration(self,profile:&str,root:&Path,state:&Path)->Result<PendingDirectRegistration>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let lock=self.lock()?;
        let record=self.prepare_registration(profile,root,state,"direct",false)?;
        Ok(PendingDirectRegistration{registry:self,record,_lock:lock})
    }
    pub fn register(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool)->Result<()>{
        ensure!(valid_profile(profile)&&matches!(mode,"native"|"direct"|"restic"|"wps"),"invalid desktop profile");
        let _lock=self.lock()?;
        self.save(&self.prepare_registration(profile,root,state,mode,cloud)?)
    }
    // Called under the registry lock by both ordinary and staged registration.
    fn prepare_registration(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool)->Result<Registration>{
        let root=root.canonicalize()?;
        if mode=="direct"&&!state.join("direct.db").try_exists()?{self.reject_missing_direct_binding_unlocked(profile,&root,state)?;}
        let records=self.list_unlocked()?;
        let prior=records.iter().find(|old|old.profile==profile);
        if let Some(old)=prior{
            ensure!(!old.retired,"workspace is retired; original binding and index are retained");
            if old.cloud{
                ensure!(cloud&&old.mode==mode&&identity(&root)?==old.root_id
                    &&identity(&state.canonicalize()?)?==old.state_id,"detach existing online-only workspace first");
            }
        }
        Self::check_pair(&records,profile,&root,state)?;
        let (state,internal)=crate::model::prepare_state_directory(&root,state,true)?;
        ensure!(internal||!overlap(&root,&state),"workspace and index must be disjoint except reserved .cloudsync-work/index");
        let root_id=identity(&root)?;let state_id=identity(&state)?;
        Self::check_pair(&records,profile,&root,&state)?;
        if let Some(old)=prior.filter(|old|old.cloud){
            ensure!(old.root_id==root_id&&old.state_id==state_id,"workspace or index changed during registration");
        }
        Ok(Registration{profile:profile.into(),root,state,mode:mode.into(),cloud,root_id,state_id,retired:false,cleanup_pending:false})
    }
    fn save(&self,r:&Registration)->Result<()>{
        let mut tmp=tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut tmp,r)?;tmp.write_all(b"\n")?;tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join(format!("{}.json",r.profile))).map_err(|e|e.error)?;
        crate::model::sync_dir(&self.directory)
    }
    /// The desktop primary lease is held until the detach receipt. Check the
    /// requested binding before provider startup, hydration or unregistration.
    /// A legacy profile with no record may only target an unclaimed tree.
    pub fn check_desktop_detach(&self,profile:&str,root:&Path,state:Option<&Path>,mode:&str)->Result<()>{
        ensure!(valid_profile(profile)&&matches!(mode,"native"|"wps"|"restic")
            &&(mode=="native")==state.is_none(),"invalid desktop detach request");
        let root=root.canonicalize().context("open desktop detach root")?;
        let state=state.map(Path::canonicalize).transpose().context("open desktop detach index")?;
        let _lock=self.retirement_registry_lock()?;
        let records=self.list_unlocked()?;
        for path in std::iter::once(&root).chain(state.iter()){
            check_unclaimed(&records,Some(profile),path).context("detach target overlaps another desktop workspace")?;
        }
        for record in records.iter().filter(|r|r.profile==profile){
            ensure!(!record.retired&&record.mode==mode&&record.root==root
                &&state.as_ref().is_none_or(|p|p==&record.state)
                &&identity(&root)?==record.root_id&&identity(&record.state)?==record.state_id,
                "desktop detach target differs from registered workspace");
            // Allow a retry after the agent completed but the desktop missed
            // its receipt. Never let an ordinary record detach a new provider.
            #[cfg(windows)]
            if !record.cloud{crate::cloud::ensure_retirement_unregistered_root(&root)?;}
        }
        Ok(())
    }
    pub fn detached(&self,profile:&str)->Result<()>{
        let _lock=self.lock()?;
        if let Some(mut r)=self.list_unlocked()?.into_iter().find(|r|r.profile==profile){ensure!(!r.retired,"workspace is retired");
            if r.cloud{
                ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,"workspace or index changed during detach");
                #[cfg(windows)]
                crate::cloud::ensure_retirement_unregistered_root(&r.root)?;
                r.cloud=false;self.save(&r)?;
            }
        }
        Ok(())
    }
    pub fn select(&self,path:&Path)->Result<Selection>{
        let path=path.canonicalize()?;
        let _lock=self.lock()?;
        for r in self.list_unlocked()?{
            if r.retired{continue}
            let Ok(rel)=path.strip_prefix(&r.root)else{continue};
            if rel.as_os_str().is_empty(){continue}
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,"workspace or index replaced");
            let relative=rel.to_str().context("unsupported workspace path")?.replace('\\',"/");
            ensure!(crate::model::valid_path(&relative),"invalid workspace selection");
            let excluded=crate::exclusions::Rules::read(&r.state)?.excludes(&relative);
            let mut prefix="workspace".to_owned();
            if r.mode=="restic"{
                use rusqlite::OptionalExtension;
                let db=rusqlite::Connection::open_with_flags(r.state.join("restic-workspace.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                db.busy_timeout(std::time::Duration::from_secs(3))?;
                let head:Option<String>=db.query_row("SELECT value FROM meta WHERE key='restic_head'",[],|r|r.get(0)).optional()?;
                if let Some(head)=head{let head:serde_json::Value=serde_json::from_str(&head)?;prefix=head.get("root").and_then(|v|v.as_str()).context("invalid repository head")?.to_owned();}
            }
            let repository_path=if prefix.is_empty(){relative.clone()}else{format!("{prefix}/{relative}")};
            return Ok(Selection{workspace:r,relative,excluded,repository_path})
        }
        anyhow::bail!("Select a file or directory inside a configured CloudSync workspace")
    }
    pub fn exclude(&self,path:&Path,exclude:bool)->Result<Selection>{
        let selection=self.select(path)?;
        crate::exclusions::set_manual(&selection.workspace.state,&selection.relative,exclude)?;
        let signal=selection.workspace.state.join("sync.request");
        let mut tmp=tempfile::NamedTempFile::new_in(&selection.workspace.state)?;
        tmp.write_all(b"1\n")?;tmp.as_file().sync_all()?;tmp.persist(signal).map_err(|e|e.error)?;
        let mut selection=selection;
        selection.excluded=crate::exclusions::Rules::read(&selection.workspace.state)?.excludes(&selection.relative);
        Ok(selection)
    }
    /// Opt-in report for paired newer Desktop. Rule mutation and refresh are separate.
    pub fn exclude_report(&self,path:&Path,exclude:bool)->Result<ExclusionReport>{
        let selection=self.select(path)?;
        crate::exclusions::set_manual(&selection.workspace.state,&selection.relative,exclude)?;
        // A completed rule write is not an unperformed mutation just because
        // notification or effective-rule readback fails.
        let same_binding=|| -> Result<()>{
            ensure!(identity(&selection.workspace.root)?==selection.workspace.root_id&&identity(&selection.workspace.state)?==selection.workspace.state_id,"workspace or index replaced");
            Ok(())
        };
        let effective_excluded=same_binding().and_then(|_|crate::exclusions::Rules::read(&selection.workspace.state)).ok().map(|r|r.excludes(&selection.relative));
        let refresh_requested=same_binding().and_then(|_|request_exclusion_refresh(&selection.workspace.state)).is_ok();
        Ok(ExclusionReport{schema:1,rule_committed:true,refresh_requested,effective_excluded})
    }
    /// Idempotent signal-only retry. Never calls set_manual or changes rules.
    pub fn refresh_exclusions(&self,path:&Path)->Result<()>{
        let selection=self.select(path)?;
        ensure!(identity(&selection.workspace.root)?==selection.workspace.root_id&&identity(&selection.workspace.state)?==selection.workspace.state_id,"workspace or index replaced");
        request_exclusion_refresh(&selection.workspace.state)
    }
    #[cfg(windows)]
    pub fn prepare_uninstall(&self)->Result<()>{
        let _lock=self.retirement_registry_lock()?;
        let mut records=self.list_unlocked()?;
        let mut leases=Vec::new();
        let mut plain_only=std::collections::HashSet::new();
        let mut unstarted=std::collections::HashSet::new();
        // Preflight all profiles before changing the first one. Retained
        // locks also cover independent CLI writers without a desktop profile.
        for r in &records{
            ensure!(!r.cleanup_pending,"workspace recovery pending for profile {}",r.profile);
            if !r.cloud{continue}
            ensure!(!r.retired,"retired cloud workspace requires recovery");
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,
                "workspace or index unavailable: {}",r.profile);
            leases.push(self.profile_lock_under_registry(&r.profile,false,true)?);
            leases.push(self.profile_lock_under_registry(&r.profile,true,true)?);
            let pair=Self::lock_detach_pair(&r.root,&r.state)?;
            if pair.unstarted{
                ensure!(r.mode!="direct","Direct workspace has lost its instance locks");
                unstarted.insert(r.profile.clone());
                plain_only.insert(r.profile.clone());
            }
            leases.extend(pair.held);
            if r.mode=="wps"{crate::wps::sync::check_removal_journals(&r.state)?;}
            if crate::cloud::owned_root(&r.root)?{
                ensure!(r.mode!="restic"&&!plain_only.contains(&r.profile),
                    "keep files locally and disconnect profile {} before uninstalling",r.profile);
                crate::cloud::check_local_revert_tree(&r.root)?;
            }else{
                crate::cloud::ensure_retirement_unregistered_root(&r.root)?;
                crate::cloud::ensure_plain_tree(&r.root)?;
                plain_only.insert(r.profile.clone());
            }
        }
        // No instance lock exists for these records. An independent CLI can
        // create one while other profiles are being checked.
        for r in records.iter().filter(|r|unstarted.contains(&r.profile)){
            crate::model::hold_unstarted_layout(&r.root,&r.state)?;
        }
        for r in records.iter_mut().filter(|r|r.cloud){
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,
                "workspace or index changed during uninstall");
            if r.mode=="restic"||plain_only.contains(&r.profile){
                crate::cloud::ensure_retirement_unregistered_root(&r.root)?;
                crate::cloud::ensure_plain_tree(&r.root)?;
            }else{
                crate::cloud::detach(&r.root,None,None)?;
            }
            if unstarted.contains(&r.profile){
                crate::model::hold_unstarted_layout(&r.root,&r.state)?;
            }
            r.cloud=false;self.save(r)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_internal_index_is_only_overlap_exception(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("one");let other=t.path().join("two");
        fs::create_dir(&root).unwrap();fs::create_dir(&other).unwrap();
        let state=root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        reg.register("one",&root,&state,"wps",false).unwrap();
        assert!(reg.register("one",&root,&root.join("bad-index"),"wps",false).is_err());
        assert!(!root.join("bad-index").exists());
        assert!(reg.register("two",&other,&state,"direct",false).is_err());
        fs::write(state.join("wps-sync.db"),b"test-only").unwrap();
        assert!(reg.select(&state.join("wps-sync.db")).is_err());
        assert_eq!(reg.list().unwrap().len(),1);
    }
    #[test]
    fn isolated_profiles_and_manual_rules(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let a=t.path().join("one");let b=t.path().join("two");
        let x=t.path().join("ix");let y=t.path().join("iy");
        fs::create_dir(&a).unwrap();fs::create_dir(&b).unwrap();
        reg.register("one",&a,&x,"native",false).unwrap();
        reg.register("two",&b,&y,"direct",false).unwrap();
        assert!(reg.register("three",&a,&y,"restic",true).is_err());
        fs::write(a.join("a.txt"),"one").unwrap();fs::write(b.join("a.txt"),"two").unwrap();
        assert!(reg.exclude(&a.join("a.txt"),true).unwrap().excluded);
        assert!(!reg.select(&b.join("a.txt")).unwrap().excluded);
        assert!(!reg.exclude(&a.join("a.txt"),false).unwrap().excluded);
        assert_eq!(reg.list().unwrap().len(),2);
        assert!(reg.select(t.path()).is_err());
    }
}

#[cfg(test)]
mod direct_missing_registry_tests{
    use super::*;
    #[test]
    fn first_direct_attempt_drop_does_not_publish_registration(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let directory=t.path().join("registry");
        fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        let record=directory.join("fixture.json");
        let pending=Registry{directory:directory.clone()}.begin_direct_registration("fixture",&root,&state).unwrap();
        assert!(!record.exists());drop(pending);assert!(!record.exists());
        let pending=Registry{directory:directory.clone()}.begin_direct_registration("fixture",&root,&state).unwrap();
        assert!(!record.exists());drop(pending);assert!(!record.exists());
    }
    #[test]
    fn prior_direct_registration_missing_index_is_retained(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let directory=t.path().join("registry");
        fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        let registry=Registry{directory:directory.clone()};
        registry.check_direct_fresh("fixture",&root,&state).unwrap();assert!(!directory.exists());
        registry.register("fixture",&root,&state,"direct",false).unwrap();
        let record=directory.join("fixture.json");let before=fs::read(&record).unwrap();
        assert!(registry.check_direct_fresh("fixture",&root,&state).is_err());
        assert!(registry.register("fixture",&root,&state,"direct",false).is_err());
        assert_eq!(fs::read(&record).unwrap(),before);assert!(fs::read_dir(&state).unwrap().next().is_none());
    }
}

#[cfg(test)]
mod exclusion_report_tests{
    use super::*;
    #[test]
    fn notification_failure_does_not_undo_rule_and_refresh_only_keeps_custom_glob(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("index");
        let reg=Registry{directory:t.path().join("registry")};
        fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"native",false).unwrap();
        let file=root.join("cache.tmp");fs::write(&file,b"own").unwrap();
        let custom=state.join("exclusions.txt");fs::write(&custom,b"@no-defaults\nglob:*.tmp\n").unwrap();
        let marker=state.join("sync.request");fs::create_dir(&marker).unwrap();
        let report=reg.exclude_report(&file,true).unwrap();
        assert!(report.rule_committed&&!report.refresh_requested);
        assert_eq!(report.effective_excluded,Some(true));
        let manual=state.join("exclusions.manual.txt");
        let committed=fs::read(&manual).unwrap();assert_eq!(committed,b"path:cache.tmp\n");
        // Retain our exact synthetic blocker under a new name, do not delete it.
        fs::rename(&marker,state.join("owned-blocked-marker")).unwrap();
        reg.refresh_exclusions(&file).unwrap();assert!(marker.is_file());
        assert_eq!(fs::read(&manual).unwrap(),committed);
        reg.refresh_exclusions(&file).unwrap();assert_eq!(fs::read(&manual).unwrap(),committed);
        let include=reg.exclude_report(&file,false).unwrap();
        assert!(include.rule_committed&&include.refresh_requested);
        assert_eq!(include.effective_excluded,Some(true));
        assert_eq!(fs::read(&manual).unwrap(),b"");assert_eq!(fs::read(&custom).unwrap(),b"@no-defaults\nglob:*.tmp\n");
        assert!(reg.select(&file).unwrap().excluded);
    }
}


#[cfg(test)]
mod retirement_tests{
    use super::*;
    #[test]
    fn reconnect_waits_for_registry_but_rejects_a_live_profile()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");
        let state=t.path().join("index");
        fs::create_dir(&root)?;
        reg.register("fixture",&root,&state,"native",false)?;
        let reader=File::open(reg.directory.join("registry.lock"))?;
        fs2::FileExt::try_lock_shared(&reader)?;
        let release=std::thread::spawn(move||{
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(reader);
        });
        let lease=reg.admit_desktop_profile("fixture")?;
        release.join().unwrap();
        assert!(reg.admit_desktop_profile("fixture").is_err());
        drop(lease);
        let writer=reg.lock()?;
        let release=std::thread::spawn(move||{
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(writer);
        });
        assert_eq!(reg.retirement_status("fixture")?,"active");
        release.join().unwrap();
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn detached_workspace_preserves_binding_until_both_live_locks_release()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");
        let state=t.path().join("state");
        let work=root.join(crate::model::WORK);
        fs::create_dir_all(&work)?;
        reg.register("fixture",&root,&state,"wps",true)?;
        fs::write(root.join("local"),b"resident")?;
        fs::write(state.join("baseline"),b"index")?;
        let locks=[work.join("instance.lock"),state.join("instance.lock")];
        for path in &locks{File::create(path)?;}
        // Exercise the filesystem phase independently from the machine-wide census.
        let retire=||reg.retire_with("fixture",&root,&state,Registry::qualify_preserved_tree);
        assert!(retire().is_err());
        reg.detached("fixture")?;
        let path=reg.directory.join("fixture.json");
        let active=fs::read(&path)?;
        for lock in &locks{
            let held=OpenOptions::new().read(true).write(true).open(lock)?;
            fs2::FileExt::try_lock_exclusive(&held)?;
            let error=retire().unwrap_err();
            assert!(error.to_string().contains("workspace or index is active"),"{error:#}");
            assert_eq!(fs::read(&path)?,active);
            assert_eq!(reg.retirement_status("fixture")?,"active");
            drop(held);
        }
        retire()?;
        assert_eq!(reg.retirement_status("fixture")?,"retired");
        assert!(reg.select(&root.join("local")).is_err());
        assert!(reg.admit_desktop_profile("fixture").is_err());
        assert_eq!(fs::read(root.join("local"))?,b"resident");
        assert_eq!(fs::read(state.join("baseline"))?,b"index");
        Ok(())
    }
    #[test]
    fn retirement_retains_files_index_and_binding_and_fences_startup(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");let peer=t.path().join("peer");
        fs::create_dir(&root).unwrap();fs::create_dir(&peer).unwrap();
        reg.register("fixture",&root,&state,"direct",false).unwrap();
        fs::write(root.join("local"),b"local").unwrap();fs::write(state.join("direct.db"),b"index-fixture").unwrap();fs::write(peer.join("remote"),b"remote").unwrap();
        let lease=reg.admit_desktop_profile("fixture").unwrap();
        assert!(reg.retire_with("fixture",&root,&state,|_|->Result<()>{panic!("busy must not qualify")}).is_err());
        assert_eq!(reg.retirement_status("fixture").unwrap(),"active");
        drop(lease);
        let helper=reg.admit_desktop_auxiliary("fixture").unwrap();
        let helper2=reg.admit_desktop_auxiliary("fixture").unwrap();
        let primary=reg.admit_desktop_profile("fixture").unwrap();
        drop(primary);
        assert!(reg.retire_with("fixture",&root,&state,|_|->Result<()>{panic!("helper must fence retirement")}).is_err());
        drop(helper);drop(helper2);
        assert!(reg.retire_with("fixture",&peer,&state,|_|->Result<()>{panic!("wrong binding must not qualify")}).is_err());
        assert!(reg.retire_with("fixture",&root,&state,|_|->Result<()>{anyhow::bail!("synthetic unresolved placeholder")}).is_err());
        assert_eq!(reg.retirement_status("fixture").unwrap(),"active");
        reg.retire_with("fixture",&root,&state,|_|Ok(())).unwrap();
        let reopened=Registry{directory:reg.directory.clone()};
        assert_eq!(reopened.retirement_status("fixture").unwrap(),"retired");
        assert!(reopened.admit_desktop_profile("fixture").is_err());
        assert!(reopened.admit_desktop_auxiliary("fixture").is_err());
        assert!(reopened.select(&root.join("local")).is_err());
        assert!(reopened.register("fixture",&root,&state,"direct",false).is_err());
        let unused=t.path().join("unused-index");
        assert!(reopened.register("fixture",&peer,&unused,"native",false).is_err());
        assert!(!unused.try_exists().unwrap());
        assert!(reopened.register("another",&root,&state,"native",false).is_err());
        assert!(reopened.list().unwrap()[0].is_retired());
        assert_eq!(fs::read(root.join("local")).unwrap(),b"local");
        assert_eq!(fs::read(state.join("direct.db")).unwrap(),b"index-fixture");
        assert_eq!(fs::read(peer.join("remote")).unwrap(),b"remote");
    }
    #[test]
    fn desktop_detach_checks_binding_before_acting()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");
        let other=t.path().join("other");let other_state=t.path().join("other-state");
        for path in [&root,&state,&other,&other_state]{fs::create_dir(path)?;}
        reg.register("fixture",&root,&state,"wps",true)?;
        let record=reg.directory.join("fixture.json");let raw=fs::read(&record)?;
        reg.check_desktop_detach("fixture",&root,Some(&state),"wps")?;
        reg.check_desktop_detach("unrecorded",&other,Some(&other_state),"wps")?;
        assert!(reg.check_desktop_detach("fixture",&other,Some(&state),"wps").is_err());
        assert!(reg.check_desktop_detach("fixture",&root,Some(&other_state),"wps").is_err());
        assert!(reg.check_desktop_detach("fixture",&root,None,"native").is_err());
        assert!(reg.check_desktop_detach("fixture",&root,Some(&state),"restic").is_err());
        assert!(reg.check_desktop_detach("unrecorded",&root,Some(&other_state),"wps").is_err());
        assert!(reg.check_desktop_detach("unrecorded",&other,Some(&state),"wps").is_err());
        fs::rename(&state,t.path().join("original-state"))?;
        fs::create_dir(&state)?;
        assert!(reg.check_desktop_detach("fixture",&root,Some(&state),"wps").is_err());
        assert_eq!(fs::read(record)?,raw);
        Ok(())
    }
    #[test]
    fn detach_rejects_replacement_root_without_clearing_cloud_binding(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"wps",true).unwrap();
        let record=reg.directory.join("fixture.json");let raw=fs::read(&record).unwrap();
        fs::rename(&root,t.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(reg.detached("fixture").is_err());
        assert_eq!(fs::read(&record).unwrap(),raw);
    }
    #[test]
    fn retirement_legacy_record_and_cloud_hold(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"wps",true).unwrap();
        let record=reg.directory.join("fixture.json");let raw=fs::read(&record).unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&raw).unwrap().get("retired").is_none());
        assert!(reg.retire_with("fixture",&root,&state,|_|->Result<()>{panic!("cloud must not qualify")}).is_err());
        assert_eq!(fs::read(&record).unwrap(),raw);
        assert_eq!(reg.retirement_status("fixture").unwrap(),"active");
        assert_eq!(reg.retirement_status("unknown").unwrap(),"unregistered");
        let empty=Registry{directory:t.path().join("empty-registry")};
        assert_eq!(empty.retirement_status("fixture").unwrap(),"unregistered");
        assert!(!empty.directory.exists());
        fs::create_dir(&empty.directory).unwrap();
        assert_eq!(empty.retirement_status("fixture").unwrap(),"unregistered");
        assert!(fs::read_dir(&empty.directory).unwrap().next().is_none());
    }
}


#[cfg(all(test,windows))]
mod retirement_existing_lock_tests{
    use super::*;
    #[test]
    fn uninstall_handles_unstarted_plain_workspace_without_creating_locks()->Result<()>{
        let temp=tempfile::tempdir()?;
        let reg=Registry{directory:temp.path().join("registry")};
        let root=temp.path().join("plain");
        let state=temp.path().join("state");
        fs::create_dir(&root)?;
        reg.register("fixture",&root,&state,"wps",true)?;
        fs::write(root.join("file"),b"kept")?;
        reg.prepare_uninstall()?;
        assert!(!reg.list()?[0].cloud);
        assert!(!root.join(crate::model::WORK).exists());
        assert!(!state.join("instance.lock").exists());
        assert_eq!(fs::read(root.join("file"))?,b"kept");
        Ok(())
    }
    #[test]
    fn uninstall_preflights_every_workspace_before_clearing_plain_registrations()->Result<()>{
        let temp=tempfile::tempdir()?;
        let reg=Registry{directory:temp.path().join("registry")};
        for name in ["first","second"]{
            let root=temp.path().join(name);
            let state=temp.path().join(format!("{name}-index"));
            fs::create_dir(&root)?;
            reg.register(name,&root,&state,"wps",true)?;
            fs::create_dir(root.join(crate::model::WORK))?;
            File::create(root.join(crate::model::WORK).join("instance.lock"))?;
            File::create(state.join("instance.lock"))?;
            fs::write(root.join("keep"),name)?;
        }
        let records=reg.list()?;
        let last=records.last().unwrap();
        let unchanged=||->Result<()>{
            assert!(reg.list()?.iter().all(|r|r.cloud));
            for r in &records{assert_eq!(fs::read_to_string(r.root.join("keep"))?,r.profile);}
            Ok(())
        };
        let active=reg.admit_desktop_profile(&last.profile)?;
        assert!(reg.prepare_uninstall().is_err());unchanged()?;drop(active);
        let helper=reg.admit_desktop_auxiliary(&last.profile)?;
        assert!(reg.prepare_uninstall().is_err());unchanged()?;drop(helper);
        let db=rusqlite::Connection::open(last.state.join("wps-sync.db"))?;
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            INSERT INTO wps_meta VALUES('remote_delete_intent_v1','incomplete')")?;
        let error=reg.prepare_uninstall().unwrap_err();
        assert!(format!("{error:#}").contains("decode pending WPS file deletion"),"{error:#}");
        unchanged()?;
        db.execute_batch("DELETE FROM wps_meta")?;
        drop(db);
        reg.prepare_uninstall()?;
        assert!(reg.list()?.iter().all(|r|!r.cloud));
        for r in &records{assert_eq!(fs::read_to_string(r.root.join("keep"))?,r.profile);}
        Ok(())
    }
    #[test]
    fn existing_workspace_lock_qualification_retains_and_rejects_hardlink(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();reg.register("fixture",&root,&state,"wps",false).unwrap();
        let record=reg.list().unwrap().pop().unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        let work=record.root.join(crate::model::WORK);fs::create_dir(&work).unwrap();
        let a=work.join("instance.lock");let b=record.state.join("instance.lock");
        File::create(&a).unwrap();File::create(&b).unwrap();
        let held=Registry::existing_workspace_locks(&record).unwrap();
        assert_eq!(held.len(),2);assert!(Registry::existing_workspace_locks(&record).is_err());
        drop(held);
        let database=record.state.join("wps-sync.db");
        assert!(!database.exists(),"checking locks must not create a missing index");
        let db=rusqlite::Connection::open(&database).unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_local_restore_verified_v1(path TEXT)").unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        db.execute_batch("DROP TABLE wps_local_restore_verified_v1;
            INSERT INTO wps_meta VALUES('remote_delete_intent_v1','incomplete')").unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        db.execute_batch("DELETE FROM wps_meta WHERE key='remote_delete_intent_v1'").unwrap();
        drop(db);
        assert_eq!(Registry::existing_workspace_locks(&record).unwrap().len(),2);
        let alias=work.join("owned-lock-alias");fs::hard_link(&a,&alias).unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        assert_eq!(fs::metadata(&a).unwrap().len(),0);assert_eq!(fs::metadata(&alias).unwrap().len(),0);
        fs::remove_file(&alias).unwrap(); // only the synthetic alias just created above
        assert_eq!(Registry::existing_workspace_locks(&record).unwrap().len(),2);
    }
}


#[cfg(test)]
mod retirement_cloud_pending_tests{
    use super::*;
    #[test]
    fn retired_cloud_pending_cannot_start_or_be_adopted(){
        let t=tempfile::tempdir().unwrap();let reg=Registry{directory:t.path().join("registry")};
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"wps",true).unwrap();
        fs::write(root.join("ordinary"),b"retained").unwrap();
        reg.retire_with_policy("fixture",&root,&state,true,|_|Ok(())).unwrap();
        let reopened=Registry{directory:reg.directory.clone()};
        assert_eq!(reopened.retirement_status("fixture").unwrap(),"retired_pending");
        assert!(reopened.admit_desktop_profile("fixture").is_err());
        assert!(reopened.admit_desktop_auxiliary("fixture").is_err());
        assert!(reopened.register("fixture",&root,&state,"wps",true).is_err());
        assert!(reopened.select(&root.join("ordinary")).is_err());
        let record=reopened.list().unwrap().pop().unwrap();
        assert!(record.is_retired()&&record.cleanup_pending()&&record.cloud);
        #[cfg(windows)]
        {
            let file=reg.directory.join("fixture.json");
            let before=fs::read(&file).unwrap();
            let error=reopened.prepare_uninstall().expect_err("uninstall lost pending recovery");
            assert!(format!("{error:#}").contains("workspace recovery pending"),"{error:#}");
            assert_eq!(fs::read(file).unwrap(),before);
        }
        assert_eq!(fs::read(root.join("ordinary")).unwrap(),b"retained");
    }
}

#[cfg(test)]
mod renamed_binding_tests;

#[cfg(all(test,windows))]
mod unstarted_retirement_tests;
