//! Per-user desktop workspace registry, used for Shell commands and safe removal.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};

/// Unversioned pre-`processor_family` workspace registration layout.
pub const WORKSPACE_SCHEMA_V1_PRE_FAMILY:u32=1;
/// Unversioned workspace registration layout that already records `processor_family`.
pub const WORKSPACE_SCHEMA_V2_UNVERSIONED_FAMILY:u32=2;
/// Current internal workspace registration & state schema version (strictly required at runtime).
pub const CURRENT_WORKSPACE_SCHEMA_VERSION:u32=3;

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Registration{
    pub schema_version:u32,
    pub profile:String,pub root:PathBuf,pub state:PathBuf,pub mode:String,pub cloud:bool,
    pub processor_family:cloudsync_base::processor_family::ProcessorFamily,
    #[doc(hidden)] pub root_id:String,#[doc(hidden)] pub state_id:String,
    #[serde(default,skip_serializing_if="is_false")]
    #[doc(hidden)] pub retired:bool,
    #[serde(default,skip_serializing_if="is_false")]
    #[doc(hidden)] pub cleanup_pending:bool,
}
/// Folders and identities, the part of a record every version has written.
#[derive(Deserialize)]
struct Folders{root:PathBuf,state:PathBuf,root_id:String,state_id:String}
impl Folders{
    fn read(record:&[u8])->Option<Self>{
        serde_json::from_slice::<Self>(record).ok().filter(|f|f.root.is_absolute()&&f.state.is_absolute()
            &&!f.root_id.is_empty()&&!f.state_id.is_empty())
    }
}
/// A record this version cannot use, for example one written before the
/// processor family was stored. Its workspace stays refused, its folders stay
/// protected. Without readable folders nothing can be checked against it.
struct HeldRegistration{profile:String,record:PathBuf,folders:Option<Folders>,reason:String}
impl HeldRegistration{
    fn error(&self)->anyhow::Error{
        let record=self.record.display();
        let kept=match &self.folders{
            Some(f)=>format!("kept unchanged: record {record}, workspace {}, index {}",f.root.display(),f.state.display()),
            None=>format!("kept unchanged: record {record}; its folders are unknown, so no new folder can be checked against them"),
        };
        anyhow::anyhow!("{}",self.reason).context(kept)
            .context(format!("workspace registration {} is unreadable or invalid; retained",self.profile))
    }
}
/// Folders that belong to one record, usable or held.
#[doc(hidden)] pub struct Claim<'a>{profile:&'a str,root:&'a Path,state:&'a Path,root_id:&'a str,state_id:&'a str,held:Option<&'a HeldRegistration>}
impl<'a> From<&'a Registration> for Claim<'a>{
    fn from(r:&'a Registration)->Self{
        Self{profile:&r.profile,root:&r.root,state:&r.state,root_id:&r.root_id,state_id:&r.state_id,held:None}
    }
}
/// Everything the registry directory names. A held record never counts as an
/// absent one.
#[derive(Default)]
#[doc(hidden)] pub struct Records{usable:Vec<Registration>,held:Vec<HeldRegistration>}
impl Records{
    #[doc(hidden)] pub fn find(&self,profile:&str)->Result<Option<&Registration>>{
        if let Some(held)=self.held.iter().find(|h|h.profile==profile){return Err(held.error())}
        Ok(self.usable.iter().find(|r|r.profile==profile))
    }
    #[doc(hidden)] pub fn take(self,profile:&str)->Result<Option<Registration>>{
        self.find(profile)?;
        Ok(self.usable.into_iter().find(|r|r.profile==profile))
    }
    #[doc(hidden)] pub fn all_usable(self)->Result<Vec<Registration>>{
        match self.held.first(){Some(held)=>Err(held.error()),None=>Ok(self.usable)}
    }
    #[doc(hidden)] pub fn claims(&self)->Vec<Claim<'_>>{
        self.usable.iter().map(Claim::from).chain(self.held.iter().filter_map(|h|h.folders.as_ref().map(|f|
            Claim{profile:&h.profile,root:&f.root,state:&f.state,root_id:&f.root_id,state_id:&f.state_id,held:Some(h)}))).collect()
    }
    /// Required before any folder is given to a workspace for the first time.
    #[doc(hidden)] pub fn require_known_folders(&self)->Result<()>{
        match self.held.iter().find(|h|h.folders.is_none()){Some(held)=>Err(held.error()),None=>Ok(())}
    }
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
#[cfg(all(not(test),feature="test-fixtures"))]
thread_local!{static LEGACY_PROJECTION_IN_TEST:std::cell::Cell<bool>=const{std::cell::Cell::new(false)}}
/// Lets a unit test of a crate above write legacy projections from its own
/// thread, as the unit tests here can. The feature alone opens nothing: Cargo
/// also turns it on for programs that it builds next to those tests.
#[cfg(all(not(test),feature="test-fixtures"))] #[doc(hidden)]
pub fn allow_legacy_projection_in_this_test(){LEGACY_PROJECTION_IN_TEST.set(true);}
#[derive(Clone)]
pub struct Registry{#[doc(hidden)] pub directory:PathBuf,#[doc(hidden)] pub user_scope:Option<PathBuf>}
#[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
struct FixtureRegistryIdentity{anchor:PathBuf,anchor_id:String,parent:PathBuf,parent_id:String,registry_id:String}
#[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
fn fixture_registries()->&'static std::sync::Mutex<std::collections::BTreeMap<PathBuf,FixtureRegistryIdentity>>{
    static OWNED:std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<PathBuf,FixtureRegistryIdentity>>>=std::sync::OnceLock::new();
    OWNED.get_or_init(Default::default)
}
#[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
fn fixture_directory_identity(path:&Path)->Result<String>{
    ensure!(path.canonicalize()?==path,"fixture path is not canonical");
    #[cfg(windows)]{
        cloudsync_base::model::ordinary_directory_full_identity(path)
    }
    #[cfg(not(windows))]{identity(path)}
}
#[cfg(windows)]
pub struct RecoveryTarget{path:PathBuf,parent_id:String}
#[cfg(windows)]
impl RecoveryTarget{
    pub fn path(&self)->&Path{&self.path}
    pub fn parent_id(&self)->&str{&self.parent_id}
}
/// The folders a Direct owner has open, for the registration that it confirms.
pub trait DirectOwnerPaths{
    fn registration_paths(&self)->Result<(&Path,&Path)>;
}
/// In-memory reservation; dropping it leaves prior registrations unchanged.
pub struct PendingDirectRegistration{registry:Registry,record:Registration,_lock:File}
impl PendingDirectRegistration{
    pub fn commit(self,direct:&impl DirectOwnerPaths)->Result<()>{
        self.registry.require_legacy_fixture_projection()?;
        let (root,state)=direct.registration_paths()?;
        ensure!(root==self.record.root&&state==self.record.state
            &&identity(root)?==self.record.root_id&&identity(state)?==self.record.state_id,"Direct registration identity changed");
        self.registry.save(&self.record)
    }
}
/// Explicit setup holds the registry lock and real newly acquired workspace.
    /// There is no public constructor for the fresh owner witness.
pub struct PendingFamilyRegistration{
    registry:Registry,
    record:Registration,
    workspace:cloudsync_base::model::Workspace,
    _lock:File,
}
pub struct FreshRegisteredOwner<'a>{pending:&'a PendingFamilyRegistration}
impl FreshRegisteredOwner<'_>{
    pub fn verify_current(&self)->Result<()>{self.pending.fresh_owner().map(|_|())}
    pub fn profile(&self)->&str{&self.pending.record.profile}
    pub fn root_id(&self)->&str{&self.pending.record.root_id}
    pub fn state_id(&self)->&str{&self.pending.record.state_id}
    pub fn family(&self)->cloudsync_base::processor_family::ProcessorFamily{self.pending.record.processor_family}
    pub fn workspace(&self)->&cloudsync_base::model::Workspace{&self.pending.workspace}
    pub(crate) fn registry(&self)->&Registry{&self.pending.registry}
    pub fn verify_runtime_mode(&self,mode:&str,cloud:bool)->Result<()>{
        self.pending.record.require_runtime_mode(mode,cloud)
    }
}
/// Actual existing registration and live writer owner. Construction compares
/// exact registry data/current physical IDs; no public field/constructor.
pub struct RegisteredFamilyOwner<'a>{
    registry:&'a Registry,
    record:Registration,
    workspace:&'a cloudsync_base::model::Workspace,
}
impl RegisteredFamilyOwner<'_>{
    pub fn profile(&self)->&str{&self.record.profile}
    pub fn root_id(&self)->&str{&self.record.root_id}
    pub fn state_id(&self)->&str{&self.record.state_id}
    pub fn family(&self)->cloudsync_base::processor_family::ProcessorFamily{self.record.processor_family}
    pub fn workspace(&self)->&cloudsync_base::model::Workspace{self.workspace}
    pub(crate) fn registry(&self)->&Registry{self.registry}
    pub fn verify_runtime_mode(&self,mode:&str,cloud:bool)->Result<()>{
        self.record.require_runtime_mode(mode,cloud)
    }
    pub fn verify_current(&self)->Result<()>{
        self.workspace.require_exclusive_owner()?;
        verify_current_family_record(self.registry,&self.record,self.workspace)
    }
}
/// Noncreating read-side preflight of the registered projection and real
/// shared workspace. No writer token is obtained by this holder.
pub struct RegisteredFamilyInspection<'a>{
    registry:&'a Registry,
    record:Registration,
    workspace:cloudsync_base::model::Workspace,
}
impl RegisteredFamilyInspection<'_>{
    pub fn profile(&self)->&str{&self.record.profile}
    pub fn root_id(&self)->&str{&self.record.root_id}
    pub fn state_id(&self)->&str{&self.record.state_id}
    pub fn family(&self)->cloudsync_base::processor_family::ProcessorFamily{self.record.processor_family}
    pub fn workspace(&self)->&cloudsync_base::model::Workspace{&self.workspace}
    pub(crate) fn registry(&self)->&Registry{self.registry}
    pub fn runtime_mode(&self)->&str{&self.record.mode}
    pub fn cloud_enabled(&self)->bool{self.record.cloud}
    pub fn verify_runtime_mode(&self,mode:&str,cloud:bool)->Result<()>{
        self.record.require_runtime_mode(mode,cloud)
    }
    pub fn verify_current(&self)->Result<()>{
        verify_current_family_record(self.registry,&self.record,&self.workspace)
    }
}
/// A transition changes only the existing physical owner's runtime cloud
/// attachment bit, never its processor family or driver. Begin before
/// provider register/detach; commit after positive authoritative native proof.
pub struct PendingRuntimeModeTransition<'a,'b>{
    owner:&'a RegisteredFamilyOwner<'b>,
    verified:&'a crate::processor_family_gate::VerifiedProcessorFamily,
    cloud:bool,
}
impl PendingRuntimeModeTransition<'_,'_>{
    pub fn target_cloud(&self)->bool{self.cloud}
    pub fn commit(self)->Result<()>{
        #[cfg(not(windows))]
        anyhow::bail!("native runtime cloud transition requires Windows");
        #[cfg(windows)]
        {
            self.owner.verify_current()?;
            let record=&self.owner.record;
            let workspace=self.owner.workspace;
            self.verified.verify_registry(self.owner.registry)?;
            self.verified.verify_registration_owner(self.owner.profile(),self.owner.root_id(),self.owner.state_id(),self.owner.family())?;
            let prove=||->Result<()>{
                workspace.require_exclusive_owner()?;
                // Durable v2 binds the actual full native root/state IDs,
                // not only the legacy registry/shell identity projection.
                self.verified.verify_registration_physical(workspace)?;
                if self.cloud{
                    let r=crate::cloud::shell_query_sync_root(&workspace.root)?;
                    ensure!(r.attached()&&crate::cloud::owned_root(&workspace.root)?,
                        "runtime cloud attachment not positively verified");
                }else{
                    crate::cloud::ensure_retirement_unregistered_root(&workspace.root)?;
                    crate::cloud::ensure_plain_tree(&workspace.root)?;
                }
                Ok(())
            };
            prove()?;
            let _lock=self.owner.registry.lock()?;
            let mut actual=self.owner.registry.list_unlocked()?.take(&record.profile)?.context("runtime transition owner missing")?;
            ensure!(serde_json::to_vec(&actual)?==serde_json::to_vec(record)?
                &&identity(&actual.root)?==actual.root_id&&identity(&actual.state)?==actual.state_id,
                "runtime transition owner changed; registration retained");
            prove()?;
            self.verified.verify_registration_physical(workspace)?;
            actual.cloud=self.cloud;
            self.owner.registry.save(&actual)
        }
    }
}
fn verify_current_family_record(registry:&Registry,record:&Registration,workspace:&cloudsync_base::model::Workspace)->Result<()>{
    workspace.verify()?;
    let records=registry.read_registry_snapshot()?;
    let actual=records.find(&record.profile)?.context("registered family owner unavailable")?;
    ensure!(serde_json::to_vec(actual)?==serde_json::to_vec(record)?
        &&!actual.retired&&workspace.root==actual.root&&workspace.state==actual.state
        &&identity(&actual.root)?==actual.root_id&&identity(&actual.state)?==actual.state_id,
        "registered family owner changed");
    workspace.verify()
}
impl PendingFamilyRegistration{
    pub fn fresh_owner(&self)->Result<FreshRegisteredOwner<'_>>{
        self.workspace.require_exclusive_owner()?;
        ensure!(self.workspace.root==self.record.root&&self.workspace.state==self.record.state
            &&identity(&self.record.root)?==self.record.root_id&&identity(&self.record.state)?==self.record.state_id,
            "fresh family owner physical identity changed");
        Ok(FreshRegisteredOwner{pending:self})
    }
    /// Durable family is written first. If the process dies before registry
    /// publication, the surviving state and lock names prevent any new
    /// enrollment. Do not reconstruct an absent family from this projection.
    pub fn commit(self,verified:&crate::processor_family_gate::VerifiedProcessorFamily)->Result<cloudsync_base::model::Workspace>{
        let fresh=self.fresh_owner()?;
        verified.verify_registry(&self.registry)?;
        verified.verify_registration_owner(fresh.profile(),fresh.root_id(),fresh.state_id(),fresh.family())?;
        verified.verify_registration_physical(&self.workspace)?;
        self.registry.save_new(&self.record)?;
        Ok(self.workspace)
    }
}
impl Registration{
    /// Stable directory identity used by the desktop binary IPC contract.
    pub fn root_id(&self)->&str{&self.root_id}
    pub fn state_id(&self)->&str{&self.state_id}
    pub fn is_retired(&self)->bool{self.retired}
    pub fn cleanup_pending(&self)->bool{self.cleanup_pending}
    /// An ordinary start never changes the mode, also not after a detach.
    fn require_runtime_mode(&self,mode:&str,cloud:bool)->Result<()>{
        ensure!(self.mode==mode,"registered runtime mode differs: this workspace is registered as {}",self.mode);
        ensure!(self.cloud||!cloud,"registered runtime mode differs: Files On-Demand is off for this workspace, for example after a detach. \
            Connect it in the desktop program, or start it once with --transition-cloud-mode, to turn it on again");
        ensure!(!self.cloud||cloud,"registered runtime mode differs: Files On-Demand is still on for this workspace. \
            Keep the files locally and disconnect first, then start it without Files On-Demand");
        Ok(())
    }
}
fn is_false(value:&bool)->bool{!*value}
fn valid_profile(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'-')}
#[doc(hidden)] pub fn identity(p:&Path)->Result<String>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"workspace directory is invalid");
    let id=cloudsync_base::model::file_key(p,&m);
    ensure!(!id.is_empty(),"cannot identify workspace directory");Ok(id)
}
fn overlap(a:&Path,b:&Path)->bool{
    // canonical paths normally preserve on-disk casing. Windows and macOS also compare
    // case-insensitively to catch roots entered with alternate casing.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();
        let a=Path::new(&a);let b=Path::new(&b);a.starts_with(b)||b.starts_with(a)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {a.starts_with(b)||b.starts_with(a)}
}
/// Check before registration so the provider config cannot enter a new sync tree.
pub fn check_google_drive_storage(root:&Path,storage:&Path)->Result<()>{
    let root=root.canonicalize()?;
    ensure!(root.is_dir(),"Google Drive workspace must be an existing directory");
    ensure!(!overlap(&root,&storage.canonicalize()?),"keep Google Drive storage configuration outside the workspace");
    Ok(())
}
pub fn check_onedrive_storage(root:&Path,state:&Path,storage:&Path)->Result<()>{
    let root=root.canonicalize()?;
    let state=cloudsync_base::model::proposed_path(state)?;
    let storage=storage.canonicalize()?;
    ensure!(root.is_dir()&&!overlap(&root,&state),"OneDrive requires a separate external state directory");
    ensure!(!overlap(&root,&storage)&&!overlap(&state,&storage),"keep OneDrive configuration outside the workspace and index");
    Ok(())
}
fn valid_mode_family(mode:&str,cloud:bool,family:cloudsync_base::processor_family::ProcessorFamily)->bool{
    valid_mode(mode,cloud)&&((mode=="restic")== (family==cloudsync_base::processor_family::ProcessorFamily::Restic))
}
fn valid_mode(mode:&str,cloud:bool)->bool{
    matches!(mode,"native"|"direct"|"restic"|"wps")||(matches!(mode,"google-drive"|"onedrive"|"native-server"|"managed-local")&&!cloud)
}
// A rename changes the canonical path but preserves the directory identity.
// Check ancestors too, so a new profile cannot adopt a subtree of a moved
// workspace or index. A proposed index can have a not-yet-created suffix.
#[doc(hidden)] pub fn check_unclaimed(claims:&[Claim<'_>],except:Option<&str>,path:&Path)->Result<()>{
    let other=||claims.iter().filter(|c|Some(c.profile)!=except);
    if other().next().is_none(){return Ok(())}
    let refuse=|old:&Claim<'_>|->Result<()>{
        let text=format!("workspace or index overlaps desktop profile {}",old.profile);
        Err(match old.held{Some(held)=>held.error().context(text),None=>anyhow::Error::msg(text)})
    };
    let path=cloudsync_base::model::proposed_path(path)?;
    for old in other(){
        if overlap(&path,old.root)||overlap(&path,old.state){return refuse(old)}
    }
    let mut existing=false;
    for ancestor in path.ancestors(){
        if !existing&&!ancestor.try_exists()?{continue}
        existing=true;
        let id=identity(ancestor)?;
        for old in other(){
            if id==old.root_id||id==old.state_id{return refuse(old)}
        }
    }
    ensure!(existing,"workspace parent unavailable");
    Ok(())
}
#[cfg(windows)]
#[doc(hidden)] pub struct DetachLocks {
    #[doc(hidden)] pub held: Vec<File>,
    #[doc(hidden)] pub unstarted: bool,
}

#[cfg(unix)]
fn unix_registry_base(xdg:Option<std::ffi::OsString>,home:Option<std::ffi::OsString>,macos:bool)->Result<PathBuf>{
    // XDG relative or empty values are invalid and ignored. macOS uses its
    // normal Application Support scope. Never fall back to a shared temp path.
    let absolute=|v:std::ffi::OsString|{let p=PathBuf::from(v);p.is_absolute().then_some(p)};
    // The user's own folder may be reached through a link, such as a home on
    // another disk. Resolve it once, so that every spelling means the same
    // registry; from here on no link is followed.
    let resolved=|p:PathBuf|cloudsync_base::model::proposed_path(&p).with_context(||format!("resolve the user folder {}",p.display()));
    if !macos{if let Some(base)=xdg.and_then(absolute){return resolved(base)}}
    let home=home.and_then(absolute).context("absolute user HOME unavailable")?;
    resolved(home.join(if macos{"Library/Application Support"}else{".local/state"}))
}
#[cfg(unix)]
fn qualify_unix_registry(base:&Path,directory:&Path,create:bool)->Result<bool>{
    use std::{ffi::CString,os::fd::{AsRawFd,FromRawFd},os::unix::{ffi::OsStrExt,fs::MetadataExt}};
    ensure!(directory==base.join("CloudSync/Workspaces"),"workspace registry locator changed");
    let uid=unsafe{libc::geteuid()};
    // Walk actual directory handles using openat(O_NOFOLLOW); no arbitrary
    // app-parent or registry symlink is traversed and no read probe creates.
    // A missing path is created only below a user-owned non-writable-by-others
    // parent. Existing modes/ownership are never rewritten.
    let mut dir=File::open("/")?;
    let mut lexical=PathBuf::from("/");
    for c in directory.components(){
        let name=match c{std::path::Component::RootDir=>continue,std::path::Component::Normal(v)=>v,
            _=>anyhow::bail!("workspace registry requires a normalized absolute path")};
        let leaf=CString::new(name.as_bytes())?;
        let open=|parent:&File|unsafe{libc::openat(parent.as_raw_fd(),leaf.as_ptr(),
            libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC)};
        let mut fd=open(&dir);
        if fd<0{
            let error=std::io::Error::last_os_error();
            if error.kind()!=std::io::ErrorKind::NotFound{return Err(error).context("workspace registry path is not an ordinary directory")}
            if !create{return Ok(false)}
            let m=dir.metadata()?;
            ensure!(m.uid()==uid&&m.mode()&0o022==0,"registry creation requires user-owned directory");
            if unsafe{libc::mkdirat(dir.as_raw_fd(),leaf.as_ptr(),0o700)}!=0{
                let error=std::io::Error::last_os_error();
                if error.kind()!=std::io::ErrorKind::AlreadyExists{return Err(error.into())}
            }
            fd=open(&dir);
            if fd<0{return Err(std::io::Error::last_os_error().into())}
        }
        dir=unsafe{File::from_raw_fd(fd)};
        lexical.push(name);
        let m=dir.metadata()?;
        if lexical==base{ensure!(m.uid()==uid&&m.mode()&0o022==0,"registry state base is not user-owned")}
        else if lexical.starts_with(base){
            ensure!(m.uid()==uid&&m.mode()&0o077==0,"registry application directory must be private and user-owned");
        }
    }
    Ok(true)
}
#[cfg(unix)]
#[test]
fn unix_registry_follows_a_linked_home_but_no_link_below_it()->Result<()>{
    use std::os::unix::fs::{PermissionsExt,symlink};
    let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;
    let real=root.join("disk/user");fs::create_dir_all(&real)?;
    symlink(root.join("disk"),root.join("home"))?;
    let home=root.join("home/user").into_os_string();
    let base=unix_registry_base(None,Some(home.clone()),false)?;
    assert_eq!(base,real.join(".local/state"));
    assert_eq!(base,unix_registry_base(None,Some(real.clone().into_os_string()),false)?);
    assert_eq!(unix_registry_base(Some(home.clone()),None,false)?,real);
    assert_eq!(unix_registry_base(None,Some(home),true)?,real.join("Library/Application Support"));
    let directory=base.join("CloudSync/Workspaces");
    assert!(!qualify_unix_registry(&base,&directory,false)?&&fs::read_dir(&real)?.next().is_none());
    assert!(qualify_unix_registry(&base,&directory,true)?&&directory.is_dir());
    // A link that appears below the resolved folder is still refused.
    fs::rename(base.join("CloudSync"),root.join("elsewhere"))?;
    symlink(root.join("elsewhere"),base.join("CloudSync"))?;
    assert!(qualify_unix_registry(&base,&directory,false).is_err());
    // The folder a link leads to has to be the user's own as well.
    let open=root.join("open");fs::create_dir(&open)?;fs::set_permissions(&open,fs::Permissions::from_mode(0o777))?;
    symlink(&open,root.join("to-open"))?;
    let base=unix_registry_base(Some(root.join("to-open").into_os_string()),None,false)?;
    assert!(qualify_unix_registry(&base,&base.join("CloudSync/Workspaces"),true).is_err());
    assert!(fs::read_dir(&open)?.next().is_none());Ok(())
}
#[cfg(unix)]
#[test]
fn unix_registry_scope_no_create_private_and_no_follow()->Result<()>{
    use std::os::unix::fs::{MetadataExt,PermissionsExt,symlink};
    let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;
    assert_eq!(unix_registry_base(Some("relative".into()),Some(root.as_os_str().to_owned()),false)?,root.join(".local/state"));
    assert_eq!(unix_registry_base(Some(root.as_os_str().to_owned()),None,false)?,root);
    assert_eq!(unix_registry_base(None,Some(root.as_os_str().to_owned()),true)?,root.join("Library/Application Support"));
    let base=root.join("state");let directory=base.join("CloudSync/Workspaces");
    assert!(!qualify_unix_registry(&base,&directory,false)?);assert!(!base.exists());
    assert!(qualify_unix_registry(&base,&directory,true)?);
    assert_eq!(fs::metadata(&directory)?.mode()&0o777,0o700);
    fs::set_permissions(&directory,fs::Permissions::from_mode(0o755))?;
    assert!(qualify_unix_registry(&base,&directory,false).is_err());
    assert_eq!(fs::metadata(&directory)?.mode()&0o777,0o755);
    fs::rename(&directory,root.join("retained"))?;
    symlink(root.join("retained"),&directory)?;
    assert!(qualify_unix_registry(&base,&directory,true).is_err());
    assert!(fs::symlink_metadata(&directory)?.file_type().is_symlink());Ok(())
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
#[serde(tag="decision",rename_all="snake_case")]
pub enum WorkspaceUpgradeDecision{
    Current{version:u32},
    Upgradeable{from_version:u32,to_version:u32},
    RebuildRequired{detected_version:Option<u32>,current_version:u32,reason:String},
}
#[derive(Debug,Clone)]
pub enum WorkspaceSchemaUpgradeOutcome{
    Current(Registration),
    Upgraded{from_version:u32,to_version:u32,record:Registration},
    RebuildRequired{detected_version:Option<u32>,current_version:u32,reason:String},
}
#[derive(Debug,Clone)]
pub enum LegacyRegistrationRepair{
    AlreadyValid(Registration),
    Repaired(Registration),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRegistrationV1{
    profile:String,
    root:PathBuf,
    state:PathBuf,
    mode:String,
    cloud:bool,
    root_id:String,
    state_id:String,
    #[serde(default)]
    retired:bool,
    #[serde(default)]
    cleanup_pending:bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRegistrationV2{
    profile:String,
    root:PathBuf,
    state:PathBuf,
    mode:String,
    cloud:bool,
    processor_family:cloudsync_base::processor_family::ProcessorFamily,
    root_id:String,
    state_id:String,
    #[serde(default)]
    retired:bool,
    #[serde(default)]
    cleanup_pending:bool,
}
impl Registry{
    /// Integration tests use a private new registry in an owned TempDir, not
    /// LOCALAPPDATA or a caller-provided path. Clones share only locator, not
    /// owner or authorization; every operation still takes the real lock.
    #[cfg(any(test,debug_assertions,feature="owned-workspace-family-fixture"))]
    pub fn owned_fixture(temp:&tempfile::TempDir)->Result<Self>{
        let parent=temp.path().canonicalize()?;
        ensure!(parent.is_dir(),"owned fixture temp directory unavailable");
        let dir=tempfile::Builder::new().prefix("family-registry-").tempdir_in(&parent)?.keep();
        let directory=dir.canonicalize()?;
        ensure!(directory.parent()==Some(parent.as_path()),"fixture registry escaped owned parent");
        #[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
        {
            let witness=FixtureRegistryIdentity{anchor:parent.clone(),anchor_id:fixture_directory_identity(&parent)?,
                parent:parent.clone(),parent_id:fixture_directory_identity(&parent)?,registry_id:fixture_directory_identity(&directory)?};
            fixture_registries().lock().map_err(|_|anyhow::anyhow!("fixture registry guard unavailable"))?.insert(directory.clone(),witness);
        }
        Ok(Self{directory,user_scope:None})
    }
    /// Reopen an existing `family-registry-*` directory created inside an owned
    /// fixture `TempDir` (for cross-process restart fixtures that reconnect to
    /// the exact registered workspace without re-enrolling).
    #[cfg(any(test,debug_assertions,feature="owned-workspace-family-fixture"))]
    pub fn reopen_owned_fixture(temp:&tempfile::TempDir,existing:&Path)->Result<Self>{
        let anchor=temp.path().canonicalize()?;
        let directory=existing.canonicalize()?;
        let parent=directory.parent().context("fixture registry parent missing")?.to_path_buf();
        ensure!(anchor.is_dir()&&directory.is_dir()&&directory.starts_with(&anchor),"fixture registry escaped owned parent");
        ensure!(directory.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("family-registry-")),"unexpected fixture registry name");
        #[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
        {
            let witness=FixtureRegistryIdentity{anchor:anchor.clone(),anchor_id:fixture_directory_identity(&anchor)?,
                parent:parent.clone(),parent_id:fixture_directory_identity(&parent)?,registry_id:fixture_directory_identity(&directory)?};
            fixture_registries().lock().map_err(|_|anyhow::anyhow!("fixture registry guard unavailable"))?.insert(directory.clone(),witness);
        }
        Ok(Self{directory,user_scope:None})
    }
    /// Legacy subprocess fixture may read the standard registry location from
    /// its own LOCALAPPDATA. Create exactly fresh CloudSync/Workspaces under a
    /// real owned TempDir, never accept an arbitrary appdata path. The
    /// process-local projection permission is not inherited by the child.
    #[cfg(any(test,debug_assertions,feature="test-fixtures",feature="owned-workspace-family-fixture"))]
    pub fn owned_fixture_appdata(temp:&tempfile::TempDir)->Result<Self>{
        let anchor=temp.path().canonicalize()?;
        let parent=anchor.join("CloudSync");
        let directory=parent.join("Workspaces");
        let mut builder=fs::DirBuilder::new();
        #[cfg(unix)]{use std::os::unix::fs::DirBuilderExt;builder.mode(0o700);}
        builder.create(&parent).context("fixture appdata parent occupied")?;
        builder.create(&directory).context("fixture registry occupied")?;
        ensure!(parent.canonicalize()?==parent&&directory.canonicalize()?==directory
            &&parent.parent()==Some(anchor.as_path())&&directory.parent()==Some(parent.as_path()),"fixture appdata escaped TempDir");
        #[cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
        {
            let witness=FixtureRegistryIdentity{anchor:anchor.clone(),anchor_id:fixture_directory_identity(&anchor)?,
                parent:parent.clone(),parent_id:fixture_directory_identity(&parent)?,registry_id:fixture_directory_identity(&directory)?};
            fixture_registries().lock().map_err(|_|anyhow::anyhow!("fixture registry guard unavailable"))?.insert(directory.clone(),witness);
        }
        Ok(Self{directory,user_scope:None})
    }
    pub(crate) fn same_authority(&self,other:&Registry)->bool{self.directory==other.directory}
    /// Legacy projection writers exist only for explicit registry fixtures.
    /// Unit tests may exercise validation internals; integration test callers
    /// must hold a registry uniquely created under a real owned TempDir with
    /// the dedicated debug feature and unchanged native parent/directory IDs.
    /// No production/debug Registry::user path can use this to create owner.
    fn require_legacy_fixture_projection(&self)->Result<()>{
        #[cfg(test)]{let _=self;return Ok(())}
        #[cfg(all(not(test),feature="test-fixtures"))]
        if LEGACY_PROJECTION_IN_TEST.get(){return Ok(())}
        #[cfg(all(not(test),debug_assertions,feature="owned-workspace-family-fixture"))]{
            let fixtures=fixture_registries().lock().map_err(|_|anyhow::anyhow!("fixture registry guard unavailable"))?;
            let witness=fixtures.get(&self.directory).context("legacy registry projection requires an owned fixture")?;
            ensure!(self.directory.parent()==Some(witness.parent.as_path())
                &&(witness.parent==witness.anchor||witness.parent.parent()==Some(witness.anchor.as_path()))
                &&fixture_directory_identity(&witness.anchor)?==witness.anchor_id
                &&fixture_directory_identity(&witness.parent)?==witness.parent_id
                &&fixture_directory_identity(&self.directory)?==witness.registry_id,
                "fixture registry owner changed");
            Ok(())
        }
        #[cfg(all(not(test),not(all(debug_assertions,feature="owned-workspace-family-fixture"))))]
        {anyhow::bail!("legacy registry projection is unavailable; use typed processor family owner")}
    }
    pub fn user()->Result<Self>{
        #[cfg(windows)]{
            let base=std::env::var_os("LOCALAPPDATA").context("desktop workspace directory unavailable")?;
            Ok(Self{directory:PathBuf::from(base).join("CloudSync").join("Workspaces"),user_scope:None})
        }
        #[cfg(unix)]{
            let base=unix_registry_base(std::env::var_os("XDG_STATE_HOME"),std::env::var_os("HOME"),cfg!(target_os="macos"))?;
            Ok(Self{directory:base.join("CloudSync").join("Workspaces"),user_scope:Some(base)})
        }
        #[cfg(not(any(windows,unix)))]{anyhow::bail!("user workspace registry unavailable on this platform")}
    }
    pub(crate) fn existing_user_directory()->Result<PathBuf>{
        let registry=Self::user()?;
        ensure!(registry.qualify_user_directory(false)?,"workspace registry does not exist");
        Ok(registry.directory)
    }
    fn qualify_user_directory(&self,create:bool)->Result<bool>{
        #[cfg(unix)] if let Some(base)=&self.user_scope{
            return qualify_unix_registry(base,&self.directory,create);
        }
        let _=(create,&self.user_scope);
        Ok(true)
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
        ensure!(self.qualify_user_directory(true)?,"workspace registry directory unavailable");
        fs::create_dir_all(&self.directory)?;
        ensure!(!fs::symlink_metadata(&self.directory)?.file_type().is_symlink(),"invalid registry directory");
        let p=self.directory.join("registry.lock");
        if let Ok(m)=fs::symlink_metadata(&p){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid registry lock");}
        let mut opts=OpenOptions::new();opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        let f=opts.open(p)?;
        #[cfg(unix)] Self::qualify_unix_lock(&f)?;
        Self::wait_registry_lock(&f,false)?;
        Ok(f)
    }
    fn record_bytes(path:&Path)->Result<Vec<u8>>{
        let ordinary=|m:&fs::Metadata|->Result<()>{
            let text="record is not an ordinary file of this user";
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()<=65536,"{text}");
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"{text}");}
            #[cfg(unix)] {use std::os::unix::fs::MetadataExt;ensure!(m.uid()==unsafe{libc::geteuid()}&&m.nlink()==1&&m.mode()&0o022==0,"{text}");}
            Ok(())
        };
        ordinary(&fs::symlink_metadata(path)?)?;
        let mut options=OpenOptions::new();options.read(true);
        #[cfg(windows)]{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        let file=options.open(path)?;
        ordinary(&file.metadata()?)?;
        let mut bytes=Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len()<=65536,"record is too large");
        Ok(bytes)
    }
    // Registry queries also run under a shared lock. Never restore a backup
    // here, and never turn an unreadable canonical registration into absence.
    #[doc(hidden)] pub fn list_unlocked(&self)->Result<Records>{
        let mut out=Records::default();
        for entry in fs::read_dir(&self.directory)?{
            let path=entry?.path();
            if path.extension().and_then(|v|v.to_str())!=Some("json"){continue}
            let Some(profile)=path.file_stem().and_then(|s|s.to_str()).filter(|s|valid_profile(s)) else{continue;};
            let (folders,reason)=match Self::record_bytes(&path){
                Ok(bytes)=>match serde_json::from_slice::<Registration>(&bytes){
                    Ok(v) if v.profile==profile&&v.schema_version==CURRENT_WORKSPACE_SCHEMA_VERSION&&valid_mode_family(&v.mode,v.cloud,v.processor_family)=>{out.usable.push(v);continue}
                    Ok(v) if v.schema_version!=CURRENT_WORKSPACE_SCHEMA_VERSION=>(Folders::read(&bytes),format!("unsupported workspace schema version {} (expected {})",v.schema_version,CURRENT_WORKSPACE_SCHEMA_VERSION)),
                    Ok(_)=>(Folders::read(&bytes),"profile, mode or processor family is invalid".to_owned()),
                    Err(e)=>(Folders::read(&bytes),e.to_string()),
                },
                Err(e)=>(None,format!("{e:#}")),
            };
            out.held.push(HeldRegistration{profile:profile.to_owned(),record:path,folders,reason});
        }
        Ok(out)
    }
    fn classify_registration_bytes(profile:&str,bytes:&[u8])->WorkspaceUpgradeDecision{
        let raw_version=serde_json::from_slice::<serde_json::Value>(bytes).ok()
            .and_then(|v|v.get("schema_version").cloned());
        if let Some(rv)=raw_version{
            match rv.as_u64().and_then(|n|u32::try_from(n).ok()){
                Some(v) if v>CURRENT_WORKSPACE_SCHEMA_VERSION=>return WorkspaceUpgradeDecision::RebuildRequired{
                    detected_version:Some(v),
                    current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                    reason:format!("workspace schema version {v} is newer than supported version {CURRENT_WORKSPACE_SCHEMA_VERSION}; rebuild workspace or upgrade CloudSync"),
                },
                Some(v) if v<CURRENT_WORKSPACE_SCHEMA_VERSION=>return WorkspaceUpgradeDecision::RebuildRequired{
                    detected_version:Some(v),
                    current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                    reason:format!("no upgrade path from workspace schema version {v} to {CURRENT_WORKSPACE_SCHEMA_VERSION}; rebuild workspace required"),
                },
                Some(_)=>{
                    if let Ok(v)=serde_json::from_slice::<Registration>(bytes){
                        if v.profile==profile&&v.schema_version==CURRENT_WORKSPACE_SCHEMA_VERSION&&valid_mode_family(&v.mode,v.cloud,v.processor_family){
                            return WorkspaceUpgradeDecision::Current{version:CURRENT_WORKSPACE_SCHEMA_VERSION};
                        }
                    }
                    return WorkspaceUpgradeDecision::RebuildRequired{
                        detected_version:Some(CURRENT_WORKSPACE_SCHEMA_VERSION),
                        current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                        reason:"workspace profile, mode, or processor family is invalid; rebuild workspace required".to_owned(),
                    };
                }
                None=>return WorkspaceUpgradeDecision::RebuildRequired{
                    detected_version:None,
                    current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                    reason:"workspace schema_version field is invalid; rebuild workspace required".to_owned(),
                },
            }
        }
        // Unversioned layouts are accepted ONLY by the explicit upgrade path,
        // never by runtime deserialization (`Registration.schema_version` is required).
        if let Ok(v2)=serde_json::from_slice::<LegacyRegistrationV2>(bytes){
            if v2.profile==profile&&v2.root.is_absolute()&&v2.state.is_absolute()
                &&!v2.root_id.is_empty()&&!v2.state_id.is_empty()
                &&valid_mode_family(&v2.mode,v2.cloud,v2.processor_family){
                return WorkspaceUpgradeDecision::Upgradeable{
                    from_version:WORKSPACE_SCHEMA_V2_UNVERSIONED_FAMILY,
                    to_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                };
            }
        }
        if let Ok(v1)=serde_json::from_slice::<LegacyRegistrationV1>(bytes){
            if v1.profile==profile&&v1.root.is_absolute()&&v1.state.is_absolute()
                &&!v1.root_id.is_empty()&&!v1.state_id.is_empty()
                &&valid_mode(&v1.mode,v1.cloud){
                if v1.mode=="restic"{
                    return WorkspaceUpgradeDecision::RebuildRequired{
                        detected_version:Some(WORKSPACE_SCHEMA_V1_PRE_FAMILY),
                        current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                        reason:"legacy Restic workspace has no automatic schema upgrader; verify repository format or rebuild workspace".to_owned(),
                    };
                }
                return WorkspaceUpgradeDecision::Upgradeable{
                    from_version:WORKSPACE_SCHEMA_V1_PRE_FAMILY,
                    to_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                };
            }
        }
        WorkspaceUpgradeDecision::RebuildRequired{
            detected_version:None,
            current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
            reason:"workspace registration is unreadable or contains unrecognized fields; rebuild workspace required".to_owned(),
        }
    }
    /// Read-only inspection of whether a workspace registration is current,
    /// has a supported automatic upgrade path, or requires a workspace rebuild.
    pub fn inspect_schema_upgrade(&self,profile:&str)->Result<WorkspaceUpgradeDecision>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let path=self.directory.join(format!("{profile}.json"));
        match Self::record_bytes(&path){
            Ok(bytes)=>Ok(Self::classify_registration_bytes(profile,&bytes)),
            Err(e)=>{
                if e.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::NotFound){
                    return Ok(WorkspaceUpgradeDecision::Current{version:CURRENT_WORKSPACE_SCHEMA_VERSION});
                }
                Ok(WorkspaceUpgradeDecision::RebuildRequired{
                    detected_version:None,
                    current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                    reason:format!("{e:#}"),
                })
            }
        }
    }
    fn upgrade_v1_to_v2(profile:&str,legacy:LegacyRegistrationV1)->Result<LegacyRegistrationV2>{
        ensure!(legacy.profile==profile&&legacy.root.is_absolute()&&legacy.state.is_absolute()
            &&!legacy.root_id.is_empty()&&!legacy.state_id.is_empty()
            &&valid_mode(&legacy.mode,legacy.cloud)&&legacy.mode!="restic",
            "legacy v1 CloudSync registration fields invalid; retained");
        if !legacy.retired{
            ensure!(identity(&legacy.root)?==legacy.root_id,"legacy workspace root identity changed; retained");
            ensure!(identity(&legacy.state)?==legacy.state_id,"legacy workspace index identity changed; retained");
        }
        Ok(LegacyRegistrationV2{
            profile:legacy.profile,
            root:legacy.root,
            state:legacy.state,
            mode:legacy.mode,
            cloud:legacy.cloud,
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            root_id:legacy.root_id,
            state_id:legacy.state_id,
            retired:legacy.retired,
            cleanup_pending:legacy.cleanup_pending,
        })
    }
    fn upgrade_v2_to_v3(profile:&str,legacy:LegacyRegistrationV2)->Result<Registration>{
        ensure!(legacy.profile==profile&&legacy.root.is_absolute()&&legacy.state.is_absolute()
            &&!legacy.root_id.is_empty()&&!legacy.state_id.is_empty()
            &&valid_mode_family(&legacy.mode,legacy.cloud,legacy.processor_family),
            "legacy v2 registration fields invalid; retained");
        if !legacy.retired{
            ensure!(identity(&legacy.root)?==legacy.root_id,"legacy workspace root identity changed; retained");
            ensure!(identity(&legacy.state)?==legacy.state_id,"legacy workspace index identity changed; retained");
        }
        Ok(Registration{
            schema_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
            profile:legacy.profile,
            root:legacy.root,
            state:legacy.state,
            mode:legacy.mode,
            cloud:legacy.cloud,
            processor_family:legacy.processor_family,
            root_id:legacy.root_id,
            state_id:legacy.state_id,
            retired:legacy.retired,
            cleanup_pending:legacy.cleanup_pending,
        })
    }
    /// Step-chainable workspace schema upgrade. Creates a one-time backup before
    /// persisting an upgraded version. Unsupported versions or changes without an
    /// upgrade step return `RebuildRequired` without mutating any file.
    pub fn upgrade_workspace_schema(&self,profile:&str)->Result<WorkspaceSchemaUpgradeOutcome>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let _primary=self.profile_lock(profile,false,true)?;
        let _aux=self.profile_lock(profile,true,true)?;
        let _lock=self.retirement_registry_lock()?;
        let path=self.directory.join(format!("{profile}.json"));
        let bytes=match Self::record_bytes(&path){
            Ok(b)=>b,
            Err(e)=>{
                if e.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::NotFound){
                    return Err(e);
                }
                return Ok(WorkspaceSchemaUpgradeOutcome::RebuildRequired{
                    detected_version:None,
                    current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                    reason:format!("{e:#}"),
                });
            }
        };
        match Self::classify_registration_bytes(profile,&bytes){
            WorkspaceUpgradeDecision::RebuildRequired{detected_version,current_version,reason}=>{
                Ok(WorkspaceSchemaUpgradeOutcome::RebuildRequired{detected_version,current_version,reason})
            }
            WorkspaceUpgradeDecision::Current{..}=>{
                let record:Registration=serde_json::from_slice(&bytes)?;
                Ok(WorkspaceSchemaUpgradeOutcome::Current(record))
            }
            WorkspaceUpgradeDecision::Upgradeable{from_version,to_version}=>{
                let mut current_version=from_version;
                let mut staged_v2:Option<LegacyRegistrationV2>=None;
                let mut upgraded:Option<Registration>=None;
                while current_version<to_version{
                    match current_version{
                        WORKSPACE_SCHEMA_V1_PRE_FAMILY=>{
                            let v1:LegacyRegistrationV1=serde_json::from_slice(&bytes)
                                .context("legacy v1 registration unreadable; retained")?;
                            staged_v2=Some(Self::upgrade_v1_to_v2(profile,v1)?);
                            current_version=WORKSPACE_SCHEMA_V2_UNVERSIONED_FAMILY;
                        }
                        WORKSPACE_SCHEMA_V2_UNVERSIONED_FAMILY=>{
                            let v2=match staged_v2.take(){
                                Some(v)=>v,
                                None=>serde_json::from_slice::<LegacyRegistrationV2>(&bytes)
                                    .context("legacy v2 registration unreadable; retained")?,
                            };
                            upgraded=Some(Self::upgrade_v2_to_v3(profile,v2)?);
                            current_version=CURRENT_WORKSPACE_SCHEMA_VERSION;
                        }
                        v=>return Ok(WorkspaceSchemaUpgradeOutcome::RebuildRequired{
                            detected_version:Some(v),
                            current_version:CURRENT_WORKSPACE_SCHEMA_VERSION,
                            reason:format!("no upgrade path from workspace schema version {v} to {CURRENT_WORKSPACE_SCHEMA_VERSION}; rebuild workspace required"),
                        }),
                    }
                }
                let record=upgraded.context("upgrade step did not produce a registration")?;
                let backup=self.directory.join(format!("{profile}.json.pre-upgrade-v{from_version}.bak"));
                match OpenOptions::new().write(true).create_new(true).open(&backup){
                    Ok(mut f)=>{f.write_all(&bytes)?;f.sync_all()?;cloudsync_base::model::sync_dir(&self.directory)?;}
                    Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{}
                    Err(e)=>return Err(e.into()),
                }
                self.save(&record)?;
                let actual=self.list_unlocked()?.take(profile)?.context("upgraded registration readback unavailable")?;
                ensure!(serde_json::to_vec(&actual)?==serde_json::to_vec(&record)?,"upgraded registration readback differs");
                Ok(WorkspaceSchemaUpgradeOutcome::Upgraded{from_version,to_version:CURRENT_WORKSPACE_SCHEMA_VERSION,record})
            }
        }
    }
    /// Backwards-compatible wrapper delegating to `upgrade_workspace_schema`.
    pub fn repair_legacy_registration(&self,profile:&str)->Result<LegacyRegistrationRepair>{
        match self.upgrade_workspace_schema(profile)?{
            WorkspaceSchemaUpgradeOutcome::Current(r)=>Ok(LegacyRegistrationRepair::AlreadyValid(r)),
            WorkspaceSchemaUpgradeOutcome::Upgraded{record,..}=>Ok(LegacyRegistrationRepair::Repaired(record)),
            WorkspaceSchemaUpgradeOutcome::RebuildRequired{reason,..}=>anyhow::bail!("{reason}"),
        }
    }
    /// The complete registry, or the first record that cannot be used.
    pub fn list(&self)->Result<Vec<Registration>>{let _lock=self.lock()?;self.list_unlocked()?.all_usable()}
    /// Workspace and index of every record, including the ones that cannot be used.
    #[doc(hidden)] pub fn claimed_folders(&self)->Result<Vec<[PathBuf;2]>>{
        let _lock=self.lock()?;
        let records=self.list_unlocked()?;
        records.require_known_folders()?;
        Ok(records.claims().iter().map(|c|[c.root.to_owned(),c.state.to_owned()]).collect())
    }

    // Keep this lease for the entire desktop agent/editor lifetime, and use
    // the same lease for retirement. No wait while holding the registry lock.
    #[doc(hidden)] pub fn retirement_registry_lock(&self)->Result<File>{
        ensure!(self.qualify_user_directory(true)?,"workspace registry directory unavailable");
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
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        #[cfg(windows)]{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&path)?;
        let m=lock.metadata()?;ensure!(m.is_file()&&m.len()==0,"invalid opened registry lock");
        #[cfg(windows)] Self::qualify_lock_handle(&lock)?;
        #[cfg(unix)] Self::qualify_unix_lock(&lock)?;
        Self::wait_registry_lock(&lock,false)?;
        Ok(lock)
    }
    #[doc(hidden)] pub fn profile_lock(&self,profile:&str,auxiliary:bool,exclusive:bool)->Result<File>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let _registry=self.retirement_registry_lock()?;
        self.profile_lock_under_registry(profile,auxiliary,exclusive)
    }
    #[doc(hidden)] pub fn profile_lock_under_registry(&self,profile:&str,auxiliary:bool,exclusive:bool)->Result<File>{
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
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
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
        #[cfg(unix)] Self::qualify_unix_lock(&lock)?;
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
    #[cfg(unix)]
    fn qualify_unix_lock(file:&File)->Result<()>{
        use std::os::unix::fs::MetadataExt;
        let m=file.metadata()?;
        ensure!(m.is_file()&&m.len()==0&&m.nlink()==1&&m.uid()==unsafe{libc::geteuid()}
            &&m.mode()&0o022==0,"invalid ordinary current-user registry lock");
        Ok(())
    }
    #[cfg(windows)]
    fn qualify_lock_handle(file:&File)->Result<()>{
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0
            &&info.dwFileAttributes&0x10==0&&info.nNumberOfLinks==1
            &&(info.dwFileAttributes&0x400==0||crate::cloud::is_local_excluded_handle(file))
            &&info.dwVolumeSerialNumber!=0&&(info.nFileIndexHigh!=0||info.nFileIndexLow!=0)
            &&info.nFileSizeHigh==0&&info.nFileSizeLow==0,"invalid ordinary single-link lock");
        Ok(())
    }
    // Registration precedes Workspace::open. A failed first launch may
    // have no lock files at all. Only permit a read-only plain-tree check
    // in that case, never start a provider or revert a placeholder.
    #[cfg(windows)]
    #[doc(hidden)] pub fn lock_detach_pair(root:&Path,state:&Path)->Result<DetachLocks>{
        for path in [root.join(cloudsync_base::model::WORK).join("instance.lock"),state.join("instance.lock")]{
            match fs::symlink_metadata(path){
                Ok(_)=>return Ok(DetachLocks{held:Self::lock_existing_pair(root,state)?,unstarted:false}),
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        let held=cloudsync_base::model::hold_unstarted_layout(root,state)?;
        crate::cloud::ensure_retirement_unregistered_root(root)?;
        crate::cloud::ensure_plain_tree(root)?;
        // Scanning a large ordinary tree can take time. Recheck that no
        // instance or database appeared while the scan was in progress.
        cloudsync_base::model::hold_unstarted_layout(root,state)?;
        Ok(DetachLocks{held,unstarted:true})
    }
    // Lock the same existing files as Workspace::open without creating a
    // missing index or accepting a renamed/replaced lock during maintenance.
    #[cfg(windows)]
    #[doc(hidden)] pub fn lock_existing_pair(root:&Path,state:&Path)->Result<Vec<File>>{
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
        let work=root.join(cloudsync_base::model::WORK);
        let excluded=|path:&Path|crate::cloud::path_is_work_or_child(path)&&crate::cloud::is_local_excluded_path(path);
        for directory in [root,state,work.as_path()]{
            let m=fs::symlink_metadata(directory)?;
            // Cloud Filter marks its registered root as a reparse point.
            // Only accept the exact provider-owned root, never a nested
            // placeholder or junction. Below the root, only the metadata that
            // CloudSync itself has excluded from synchronization is accepted.
            let ordinary=m.file_attributes()&0x400==0;
            ensure!(m.is_dir()&&!m.file_type().is_symlink()&&directory.canonicalize()?==directory
                &&(ordinary||(if directory==root{crate::cloud::owned_root(root)?}else{excluded(directory)})),
                "workspace metadata directory is unavailable or replaced");
        }
        let mut retained=Vec::new();
        for path in [work.join("instance.lock"),state.join("instance.lock")]{
            let m=fs::symlink_metadata(&path)?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&(m.file_attributes()&0x400==0||excluded(&path))&&m.len()==0,
                "workspace lock is missing or invalid; original binding retained");
            let file=OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
            Self::qualify_lock_handle(&file)?;
            fs2::FileExt::try_lock_exclusive(&file).context("workspace or index is active")?;
            retained.push(file);
        }
        Ok(retained)
    }
    #[doc(hidden)] pub fn read_registry_snapshot(&self)->Result<Records>{
        if !self.qualify_user_directory(false)?{return Ok(Records::default())}
        match fs::symlink_metadata(&self.directory){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Records::default()),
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
                return Ok(Records::default())
            }
            Err(e)=>return Err(e.into()),
            Ok(m)=>{
                ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"invalid registry lock");
                #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid registry lock");}
            }
        }
        let mut options=OpenOptions::new();options.read(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        #[cfg(windows)] {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&path)?;
        let meta=lock.metadata()?;ensure!(meta.is_file()&&meta.len()==0,"invalid opened registry lock");
        #[cfg(windows)] Self::qualify_lock_handle(&lock)?;
        #[cfg(unix)] Self::qualify_unix_lock(&lock)?;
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
    /// After `check_reconnect`: whether this registered workspace has to change
    /// its mode explicitly before it can start with or without Files On-Demand.
    pub fn reconnect_changes_cloud(&self,profile:&str,root:&Path,state:&Path,cloud:bool)->Result<bool>{
        let records=self.read_registry_snapshot()?;
        let Some(old)=records.find(profile)?.filter(|old|old.cloud!=cloud)else{return Ok(false)};
        Ok(identity(&root.canonicalize()?)?==old.root_id&&state.try_exists()?&&identity(&state.canonicalize()?)?==old.state_id)
    }
    fn check_pair(
        records: &Records,
        profile: &str,
        root: &Path,
        state: &Path
    ) -> Result<()> {
        let old = records.find(profile)?;
        let claims = records.claims();
        check_unclaimed(&claims, Some(profile), root)?;
        check_unclaimed(&claims, Some(profile), state)?;
        let Some(old) = old else {
            return records.require_known_folders()
        };
        ensure!(
            !old.retired,
            "workspace is retired; original binding and index are retained"
        );
        let same_root = identity(root)? == old.root_id;
        let same_state = match fs::symlink_metadata(state) {
            Ok(_) => identity(&state.canonicalize()?)? == old.state_id,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        // Moving either directory preserves its identity. A fresh pair must
        // not take over an old path or reuse just one half of a binding.
        if same_root && same_state {
            return Ok(())
        }
        ensure!(
            !old.cloud && !same_root && !same_state,
            "workspace or index identity changed; reconnect the original directory pair"
        );
        // Both new identities must also be disjoint from the old pair, which
        // was excluded from the overlap checks at the start of this function.
        records.require_known_folders()?;
        let prior = [Claim::from(old)];
        check_unclaimed(&prior, None, root)?;
        check_unclaimed(&prior, None, state)
    }
    /// Existing profile comparison is a read-only preflight, never creation
    /// authority. False means unregistered, not that an old index is fresh.
    pub fn check_processor_family(&self,profile:&str,family:cloudsync_base::processor_family::ProcessorFamily)->Result<bool>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let records=self.read_registry_snapshot()?;
        let Some(record)=records.find(profile)?else{return Ok(false)};
        ensure!(!record.retired&&record.processor_family==family,"processor family is immutable or workspace retired");
        Ok(true)
    }
    /// Bind an already acquired real workspace writer to an existing
    /// registration. Neither a missing profile nor a shared read companion
    /// can create a family authority or obtain this writer witness.
    /// Read-only registration locator; only common typed route can produce an observation.
    #[cfg(windows)]
    #[doc(hidden)] pub fn locate_ordinary_policy_profile(&self,root:&Path,state:&Path)->Result<(String,String)>{
        let root=root.canonicalize()?;let state=state.canonicalize()?;
        let rows=self.read_registry_snapshot()?.usable;
        let mut matching=rows.iter().filter(|r|!r.retired&&r.root==root&&r.state==state);
        let r=matching.next().context("registered policy workspace authority unavailable")?;
        ensure!(matching.next().is_none(),"registered policy workspace ambiguous");
        ensure!(matches!(r.mode.as_str(),"direct"|"wps")||(!r.cloud&&matches!(r.mode.as_str(),"onedrive"|"google-drive")),"ordinary live policy runtime unqualified");
        ensure!(r.processor_family==cloudsync_base::processor_family::ProcessorFamily::CloudSync&&identity(&root)?==r.root_id&&identity(&state)?==r.state_id,"ordinary live policy owner not qualified");
        Ok((r.profile.clone(),r.mode.clone()))
    }
    pub fn inspect_registered_family<'a>(&'a self,profile:&str,root:&Path,state:&Path,family:cloudsync_base::processor_family::ProcessorFamily)->Result<RegisteredFamilyInspection<'a>>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let record=self.read_registry_snapshot()?.take(profile)?.context("registered family unavailable")?;
        ensure!(record.processor_family==family&&!record.retired,"processor family differs from immutable workspace");
        let root=root.canonicalize()?;let state=state.canonicalize()?;
        ensure!(root==record.root&&state==record.state&&identity(&root)?==record.root_id&&identity(&state)?==record.state_id,"registered family physical owner mismatch");
        let workspace=cloudsync_base::model::Workspace::open_shared(&root,&state)?;
        let inspection=RegisteredFamilyInspection{registry:self,record,workspace};
        inspection.verify_current()?;
        Ok(inspection)
    }
    pub fn registered_family_owner<'a>(&'a self,profile:&str,w:&'a cloudsync_base::model::Workspace,family:cloudsync_base::processor_family::ProcessorFamily)->Result<RegisteredFamilyOwner<'a>>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        w.require_exclusive_owner()?;
        let record=self.read_registry_snapshot()?.take(profile)?.context("registered family owner unavailable")?;
        ensure!(record.processor_family==family&&!record.retired,"processor family differs from immutable workspace");
        let owner=RegisteredFamilyOwner{registry:self,record,workspace:w};
        owner.verify_current()?;
        Ok(owner)
    }
    /// Explicit same-owner runtime attachment change. No arbitrary bool is
    /// a creation permit: the old exact registered owner, durable family token
    /// and later independent native qualification are all required.
    pub fn begin_runtime_mode_transition<'a,'b>(&self,owner:&'a RegisteredFamilyOwner<'b>,verified:&'a crate::processor_family_gate::VerifiedProcessorFamily,cloud:bool)->Result<PendingRuntimeModeTransition<'a,'b>>{
        ensure!(self.directory==owner.registry.directory,"runtime transition registry differs");
        owner.verify_current()?;
        verified.verify_registry(owner.registry)?;
        verified.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
        verified.verify_registration_physical(owner.workspace())?;
        let record=&owner.record;
        ensure!(record.cloud!=cloud&&matches!(record.mode.as_str(),"native"|"wps"|"restic")
            &&valid_mode_family(&record.mode,cloud,record.processor_family),
            "unsupported runtime cloud attachment transition");
        Ok(PendingRuntimeModeTransition{owner,verified,cloud})
    }
    pub fn retirement_status(&self,profile:&str)->Result<&'static str>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        Ok(match self.read_registry_snapshot()?.find(profile)?{
            Some(r) if r.retired&&r.cleanup_pending=>"retired_pending",
            Some(r) if r.retired=>"retired",Some(_)=>"active",None=>"unregistered",
        })
    }
    #[doc(hidden)] pub fn retire_with<T>(&self,profile:&str,root:&Path,state:&Path,qualify:impl FnOnce(&Registration)->Result<T>)->Result<()>{
        self.retire_with_policy(profile,root,state,false,qualify)
    }
    #[doc(hidden)] pub fn retire_with_policy<T>(&self,profile:&str,root:&Path,state:&Path,allow_cloud_pending:bool,qualify:impl FnOnce(&Registration)->Result<T>)->Result<()>{
        let _lease=self.profile_lock(profile,false,true)?;
        let _auxiliary=self.profile_lock(profile,true,true)?;
        let _lock=self.retirement_registry_lock()?;
        let mut record=self.list_unlocked()?.take(profile)?.context("workspace registration not found")?;
        ensure!(!record.retired,"workspace is already retired; query status");
        ensure!(!record.cloud||allow_cloud_pending,"keep local files and detach the Files On-Demand workspace first");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,
            "workspace or index binding changed; original registration retained");
        let _qualification=qualify(&record)?;
        ensure!(identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,
            "workspace or index binding changed; original registration retained");
        record.retired=true;record.cleanup_pending=record.cloud;
        // Never delete this record: it remains a binding barrier even after
        // disappearing from shell lookup / the normal profile list in UI.
        self.save(&record)
    }
    #[cfg(windows)]
    pub fn retire_missing_root(&self,profile:&str,root:&Path,state:&Path)->Result<bool>{
        self.retire_missing_checked(profile,root,state,crate::cloud::check_workspace_retire_idle)
    }

    #[cfg(windows)]
    #[doc(hidden)] pub fn retire_missing_checked(&self,profile:&str,root:&Path,state:&Path,idle:impl Fn()->Result<()>)->Result<bool>{
        use std::os::windows::fs::MetadataExt;
        let _primary=self.profile_lock(profile,false,true)?;
        let _aux=self.profile_lock(profile,true,true)?;
        let _lock=self.retirement_registry_lock()?;
        let mut record=self.list_unlocked()?.take(profile)?
            .context("workspace registration not found")?;
        ensure!(!record.retired,"workspace already retired");
        // Only change the local registry tombstone. Never open a sync client,
        // recreate a missing path, move files or unregister by pathname.
        let verify=|input:&Path,saved:&Path,expected:&str|->Result<bool>{
            ensure!(input.is_absolute()&&input.file_name().is_some(),"invalid workspace path");
            let mut parent=input;
            let mut tail=Vec::new();
            loop{
                match fs::symlink_metadata(parent){
                    Ok(m)=>{
                        ensure!(m.is_dir()&&m.file_attributes()&0x400==0,"workspace directory changed");
                        break;
                    }
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                        tail.push(parent.file_name().context("workspace volume unavailable")?);
                        parent=parent.parent().context("workspace volume unavailable")?;
                    }
                    Err(e)=>return Err(e.into()),
                }
            }
            let mut resolved=parent.canonicalize()?;
            for part in tail.iter().rev(){resolved.push(part);}
            ensure!(resolved==saved,"workspace or index binding changed");
            if tail.is_empty(){ensure!(identity(saved)?==expected,"workspace directory replaced");}
            Ok(!tail.is_empty())
        };
        for _ in 0..2{
            idle()?;
            ensure!(verify(root,&record.root,&record.root_id)?,"sync folder exists; use normal removal");
            verify(state,&record.state,&record.state_id)?;
        }
        record.retired=true;
        record.cleanup_pending=record.cloud;
        self.save(&record)?;
        Ok(record.cleanup_pending)
    }

    #[cfg(windows)]
    pub fn prepare_wps_recovery_target(&self,profile:&str,root:&Path,state:&Path,parent:&Path)->Result<RecoveryTarget>{
        let _lock=self.retirement_registry_lock()?;
        let records=self.list_unlocked()?;
        let record=records.find(profile)?.context("workspace registration unavailable")?;
        ensure!(!record.retired&&record.mode=="wps","only active WPS currently supports recovery");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"workspace binding changed");
        ensure!(parent.is_absolute(),"choose an existing absolute local recovery parent");
        let parent=parent.canonicalize()?;
        cloudsync_base::managed_local_security::ordinary(&parent,true)?;
        cloudsync_base::managed_local_security::local_ntfs(&parent)?;
        let root_id=identity(&record.root)?;let parent_id=identity(&parent)?;
        ensure!(root_id.split_once(':').is_some_and(|(v,_)|!v.is_empty()&&parent_id.split_once(':').is_some_and(|(p,_)|p==v)),"choose recovery parent on the same local volume");
        let mut random=[0u8;16];getrandom::fill(&mut random)?;
        let leaf=format!("CloudSync-Recovery-{}",random.iter().map(|c|format!("{c:02x}")).collect::<String>());
        let target=parent.join(leaf);
        records.require_known_folders()?;
        check_unclaimed(&records.claims(),None,&target).context("choose recovery folder outside every workspace and index")?;
        ensure!(!target.try_exists()?,"recovery scope collision");
        Ok(RecoveryTarget{path:target,parent_id})
    }
    fn reject_missing_direct_binding_unlocked(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        ensure!(valid_profile(profile),"invalid desktop profile");
        let root=root.canonicalize()?;let root_id=identity(&root)?;
        let (state_path,state_id)=match fs::symlink_metadata(state){
            Ok(_)=>{let p=state.canonicalize()?;let id=identity(&p)?;(p,Some(id))},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(std::path::absolute(state)?,None),
            Err(e)=>return Err(e.into()),
        };
        for old in self.list_unlocked()?.usable{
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
        if !self.qualify_user_directory(false)?{return Ok(())}
        let m=match fs::symlink_metadata(&self.directory){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
        ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid registry directory");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"registry directory is a reparse point");}
        let p=self.directory.join("registry.lock");
        let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(fs::read_dir(&self.directory)?.next().transpose()?.is_none(),"existing registry has no coordination lock; retained");return Ok(())
        },Err(e)=>return Err(e.into())};
        ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid registry lock");
        let mut options=OpenOptions::new();options.read(true).write(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        #[cfg(windows)] {
            use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            ensure!(m.file_attributes()&0x400==0,"registry lock is a reparse point");
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let lock=options.open(&p)?;
        let m=lock.metadata()?;ensure!(m.is_file(),"invalid opened registry lock");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid opened registry lock");}
        #[cfg(unix)] Self::qualify_unix_lock(&lock)?;
        fs2::FileExt::try_lock_exclusive(&lock).context("workspace registry is busy")?;
        self.reject_missing_direct_binding_unlocked(profile,root,state)?;
        let records=self.list_unlocked()?;
        ensure!(records.find(profile)?.is_none_or(|r|!r.retired),"workspace is retired");
        records.require_known_folders()?;
        let claims=records.claims();
        check_unclaimed(&claims,Some(profile),root)?;
        check_unclaimed(&claims,Some(profile),state)
    }
    /// Hold the existing registry serialization and check all bindings before
    /// a genuine Direct connection. Do not publish a registration on failure.
    /// Called only by an explicit new workspace setup route, never reconnect.
    /// A prior registration that cannot be used keeps its folders, or refuses
    /// every setup if they are unknown. Any pre-existing work metadata fails
    /// closed; ordinary user data in root is not touched.
    pub fn begin_fresh_family_registration(self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool,family:cloudsync_base::processor_family::ProcessorFamily)->Result<PendingFamilyRegistration>{
        ensure!(valid_profile(profile)&&valid_mode_family(mode,cloud,family),"invalid fresh processor family registration");
        // Unsupported setup must not create a registry or acquire its writer lock.
        #[cfg(not(windows))]
        ensure!(mode!="managed-local","Managed Local requires Windows");
        let lock=self.lock()?;
        let existing=self.list_unlocked()?;
        ensure!(existing.find(profile)?.is_none(),"fresh setup cannot reuse existing profile");
        existing.require_known_folders()?;
        let root=root.canonicalize()?;
        let claims=existing.claims();
        check_unclaimed(&claims,None,&root)?;
        check_unclaimed(&claims,None,state)?;
        let work=root.join(cloudsync_base::model::WORK);
        match fs::symlink_metadata(&work){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(_)=>anyhow::bail!("workspace already contains work authority; retained"),
            Err(e)=>return Err(e.into()),
        }
        match fs::symlink_metadata(state){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(m)=>{
                ensure!(m.is_dir()&&!m.file_type().is_symlink(),"index directory is not fresh; retained");
                for entry in fs::read_dir(state)?{ensure!(cloudsync_base::model::prepared_exclusions(&entry?)?,"index directory is not fresh; retained");}
                #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"fresh index reparse rejected");}
            }
            Err(e)=>return Err(e.into()),
        }
        // Managed Local always had a separate new private directory. Do
        // not adopt an ordinary existing directory, or repair its ACL later.
        #[cfg(windows)]
        if mode=="managed-local"{
            ensure!(!cloud&&family==cloudsync_base::processor_family::ProcessorFamily::CloudSync,"Managed Local requires ordinary CloudSync family");
            let proposed=cloudsync_base::managed_local_security::new_path(state)?;
            ensure!(!overlap(&root,&proposed),"managed private state must be separate from workspace");
            cloudsync_base::managed_local_security::create_private(&proposed)?;
            cloudsync_base::managed_local_security::private_dir(&proposed)?;
        }
        let record=self.prepare_registration(profile,&root,state,mode,cloud,family)?;
        #[cfg(windows)]
        if mode=="managed-local"{cloudsync_base::managed_local_security::private_dir(&record.state)?;}
        let workspace=cloudsync_base::model::Workspace::open_fresh_family_workspace(&record.root,&record.state)?;
        #[cfg(windows)]
        if mode=="managed-local"{cloudsync_base::managed_local_security::private_dir(&workspace.state)?;}
        let pending=PendingFamilyRegistration{registry:self,record,workspace,_lock:lock};
        pending.fresh_owner()?;
        Ok(pending)
    }
    pub fn begin_direct_registration(self,profile:&str,root:&Path,state:&Path)->Result<PendingDirectRegistration>{
        self.require_legacy_fixture_projection()?;
        ensure!(valid_profile(profile),"invalid desktop profile");
        let lock=self.lock()?;
        let record=self.prepare_registration(profile,root,state,"direct",false,cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        Ok(PendingDirectRegistration{registry:self,record,_lock:lock})
    }
    pub fn open_onedrive(&self,profile:&str,root:&Path,state:&Path,drive:cloudsync_drives::onedrive::Drive)->Result<cloudsync_drives::onedrive::Sync>{
        self.require_legacy_fixture_projection()?;
        ensure!(valid_profile(profile),"invalid OneDrive profile");
        let _lock=self.lock()?;
        let previous=self.list_unlocked()?.take(profile)?;
        let record=self.prepare_registration(profile,root,state,"onedrive",false,cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        // Either existing authority (including a damaged/dangling object) is
        // not a new workspace. The OD owner validates it under the lease.
        let exists=|name:&str|->Result<bool>{
            match fs::symlink_metadata(record.state.join(name)){
                Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())
            }
        };
        let fresh=!exists(cloudsync_drives::onedrive::SQLITE_INDEX_NAME)?&&!exists("onedrive-v1.json")?;
        if let Some(old)=previous.filter(|r|r.mode=="onedrive"){
            ensure!(!fresh&&old.root_id==record.root_id&&old.state_id==record.state_id,
                "OneDrive profile lost its index or workspace binding");
        }
        let sync=cloudsync_drives::onedrive::Sync::with_drive(root,state,drive,fresh)?;
        self.save(&record)?;
        Ok(sync)
    }
    pub fn register(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool)->Result<()>{
        self.register_with_family(profile,root,state,mode,cloud,cloudsync_base::processor_family::ProcessorFamily::CloudSync)
    }
    pub fn register_with_family(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool,family:cloudsync_base::processor_family::ProcessorFamily)->Result<()>{
        self.require_legacy_fixture_projection()?;
        ensure!(valid_profile(profile)&&valid_mode_family(mode,cloud,family),"invalid desktop profile or processor family");
        let _lock=self.lock()?;
        self.save(&self.prepare_registration(profile,root,state,mode,cloud,family)?)
    }
    // Called under the registry lock by both ordinary and staged registration.
    fn prepare_registration(&self,profile:&str,root:&Path,state:&Path,mode:&str,cloud:bool,family:cloudsync_base::processor_family::ProcessorFamily)->Result<Registration>{
        ensure!(valid_mode_family(mode,cloud,family),"invalid processor family/runtime mode");
        let root=root.canonicalize()?;
        if mode=="direct"&&!state.join("direct.db").try_exists()?{self.reject_missing_direct_binding_unlocked(profile,&root,state)?;}
        let records=self.list_unlocked()?;
        let prior=records.find(profile)?;
        if let Some(old)=prior{
            ensure!(!old.retired,"workspace is retired; original binding and index are retained");
            ensure!(old.processor_family==family,"processor family cannot be changed after creation");
            if old.cloud{
                ensure!(cloud&&old.mode==mode&&identity(&root)?==old.root_id
                    &&identity(&state.canonicalize()?)?==old.state_id,"detach existing online-only workspace first");
            }
        }
        Self::check_pair(&records,profile,&root,state)?;
        let (state,internal)=cloudsync_base::model::prepare_state_directory(&root,state,true)?;
        ensure!(internal||!overlap(&root,&state),"workspace and index must be disjoint except reserved .cloudsync-work/index");
        let root_id=identity(&root)?;let state_id=identity(&state)?;
        Self::check_pair(&records,profile,&root,&state)?;
        if let Some(old)=prior.filter(|old|old.cloud){
            ensure!(old.root_id==root_id&&old.state_id==state_id,"workspace or index changed during registration");
        }
        Ok(Registration{schema_version:CURRENT_WORKSPACE_SCHEMA_VERSION,profile:profile.into(),root,state,mode:mode.into(),cloud,processor_family:family,root_id,state_id,retired:false,cleanup_pending:false})
    }
    /// Fresh projection is committed only after durable family enrollment.
    /// A noncooperating process can still occupy the destination despite our
    /// registry lock. Do not replace it; retain the already bound state.
    fn save_new(&self,r:&Registration)->Result<()>{
        let mut tmp=tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut tmp,r)?;tmp.write_all(b"
")?;tmp.as_file().sync_all()?;
        tmp.persist_noclobber(self.directory.join(format!("{}.json",r.profile)))
            .map_err(|e|e.error).context("fresh registry name occupied; durable workspace authority retained")?;
        cloudsync_base::model::sync_dir(&self.directory)?;
        let actual=self.list_unlocked()?.take(&r.profile)?.context("fresh registration readback unavailable")?;
        ensure!(serde_json::to_vec(&actual)?==serde_json::to_vec(r)?,"fresh registration readback differs");
        Ok(())
    }
    #[doc(hidden)] pub fn save(&self,r:&Registration)->Result<()>{
        let mut tmp=tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut tmp,r)?;tmp.write_all(b"\n")?;tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join(format!("{}.json",r.profile))).map_err(|e|e.error)?;
        cloudsync_base::model::sync_dir(&self.directory)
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
        let record=records.find(profile)?;
        if record.is_none(){records.require_known_folders()?;}
        let claims=records.claims();
        for path in std::iter::once(&root).chain(state.iter()){
            check_unclaimed(&claims,Some(profile),path).context("detach target overlaps another desktop workspace")?;
        }
        if let Some(record)=record{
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
        self.require_legacy_fixture_projection()?;
        let _lock=self.lock()?;
        if let Some(mut r)=self.list_unlocked()?.take(profile)?{ensure!(!r.retired,"workspace is retired");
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
        let records=self.list_unlocked()?;
        if let Some(held)=records.held.iter().find(|h|h.folders.as_ref().is_some_and(|f|path.starts_with(&f.root))){return Err(held.error())}
        let unknown=records.require_known_folders();
        for r in records.usable{
            if r.retired{continue}
            let Ok(rel)=path.strip_prefix(&r.root)else{continue};
            if rel.as_os_str().is_empty(){continue}
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,"workspace or index replaced");
            let relative=rel.to_str().context("unsupported workspace path")?.replace('\\',"/");
            ensure!(cloudsync_base::model::valid_path(&relative),"invalid workspace selection");
            let excluded=cloudsync_base::exclusions::Rules::read(&r.state)?.excludes(&relative);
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
        unknown?;
        anyhow::bail!("Select a file or directory inside a configured CloudSync workspace")
    }
    pub fn exclude(&self,path:&Path,exclude:bool)->Result<Selection>{
        let selection=self.select(path)?;
        cloudsync_base::exclusions::set_manual(&selection.workspace.state,&selection.relative,exclude)?;
        let signal=selection.workspace.state.join("sync.request");
        let mut tmp=tempfile::NamedTempFile::new_in(&selection.workspace.state)?;
        tmp.write_all(b"1\n")?;tmp.as_file().sync_all()?;tmp.persist(signal).map_err(|e|e.error)?;
        let mut selection=selection;
        selection.excluded=cloudsync_base::exclusions::Rules::read(&selection.workspace.state)?.excludes(&selection.relative);
        Ok(selection)
    }
    /// Opt-in report for paired newer Desktop. Rule mutation and refresh are separate.
    pub fn exclude_report(&self,path:&Path,exclude:bool)->Result<ExclusionReport>{
        let selection=self.select(path)?;
        cloudsync_base::exclusions::set_manual(&selection.workspace.state,&selection.relative,exclude)?;
        // A completed rule write is not an unperformed mutation just because
        // notification or effective-rule readback fails.
        let same_binding=|| -> Result<()>{
            ensure!(identity(&selection.workspace.root)?==selection.workspace.root_id&&identity(&selection.workspace.state)?==selection.workspace.state_id,"workspace or index replaced");
            Ok(())
        };
        let effective_excluded=same_binding().and_then(|_|cloudsync_base::exclusions::Rules::read(&selection.workspace.state)).ok().map(|r|r.excludes(&selection.relative));
        let refresh_requested=same_binding().and_then(|_|request_exclusion_refresh(&selection.workspace.state)).is_ok();
        Ok(ExclusionReport{schema:1,rule_committed:true,refresh_requested,effective_excluded})
    }
    /// Idempotent signal-only retry. Never calls set_manual or changes rules.
    pub fn refresh_exclusions(&self,path:&Path)->Result<()>{
        let selection=self.select(path)?;
        ensure!(identity(&selection.workspace.root)?==selection.workspace.root_id&&identity(&selection.workspace.state)?==selection.workspace.state_id,"workspace or index replaced");
        request_exclusion_refresh(&selection.workspace.state)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn explicit_fresh_family_owner_never_reuses_old_work_or_profile()->Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily as F;
        let d=tempfile::tempdir()?;
        let registry=d.path().join("registry");
        let root=d.path().join("root");fs::create_dir(&root)?;fs::write(root.join("user.txt"),b"kept")?;
        let state=root.join(cloudsync_base::model::WORK).join(cloudsync_base::model::INTERNAL_INDEX);
        let pending=Registry{directory:registry.clone(),user_scope:None}.begin_fresh_family_registration("fixture",&root,&state,"direct",false,F::CloudSync)?;
        let witness=pending.fresh_owner()?;
        witness.verify_current()?;
        assert_eq!(witness.family(),F::CloudSync);
        assert_eq!(witness.profile(),"fixture");
        assert_eq!(fs::read(root.join("user.txt"))?,b"kept");
        assert!(witness.workspace().state.join("instance.lock").exists());
        assert!(!registry.join("fixture.json").exists());
        drop(pending);
        // An interrupted setup retains its actual locks/marker. No retry may
        // infer fresh from the absent registration projection.
        assert!(Registry{directory:registry.clone(),user_scope:None}.begin_fresh_family_registration("fixture",&root,&state,"direct",false,F::CloudSync).is_err());
        assert!(!registry.join("fixture.json").exists());
        let peer=d.path().join("peer");fs::create_dir(&peer)?;
        let unused=d.path().join("unused");
        fs::create_dir(peer.join(cloudsync_base::model::WORK))?;fs::write(peer.join(cloudsync_base::model::WORK).join("foreign"),b"evidence")?;
        assert!(Registry{directory:registry,user_scope:None}.begin_fresh_family_registration("peer",&peer,&unused,"restic",false,F::Restic).is_err());
        assert!(!unused.exists());
        assert_eq!(fs::read(peer.join(cloudsync_base::model::WORK).join("foreign"))?,b"evidence");
        Ok(())
    }
    #[test] fn fresh_projection_noclobber_keeps_external_collision()->Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily as F;
        let d=tempfile::tempdir()?;
        let root=d.path().join("root");fs::create_dir(&root)?;
        let state=d.path().join("state");
        let registry=d.path().join("registry");
        let r=Registry{directory:registry.clone(),user_scope:None};
        let _lock=r.lock()?;
        let record=r.prepare_registration("fixture",&root,&state,"native",false,F::CloudSync)?;
        let p=registry.join("fixture.json");fs::write(&p,b"foreign collision")?;
        assert!(r.save_new(&record).is_err());assert_eq!(fs::read(&p)?,b"foreign collision");
        fs::remove_file(&p)?;
        r.save_new(&record)?;
        let bytes=fs::read(&p)?;
        assert_eq!(serde_json::from_slice::<Registration>(&bytes)?.processor_family,F::CloudSync);
        assert!(r.save_new(&record).is_err());assert_eq!(fs::read(&p)?,bytes);
        Ok(())
    }
    #[test] fn registration_projection_rejects_family_change_without_writes()->Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily as F;
        let d=tempfile::tempdir()?;let registry=d.path().join("registry");
        let root=d.path().join("root");fs::create_dir(&root)?;
        let state=d.path().join("state");
        let r=Registry{directory:registry.clone(),user_scope:None};
        r.register_with_family("fixture",&root,&state,"direct",false,F::CloudSync)?;
        let bytes=fs::read(registry.join("fixture.json"))?;
        assert!(r.check_processor_family("fixture",F::CloudSync)?);
        assert!(r.inspect_registered_family("fixture",&root,&state,F::CloudSync).is_err());
        assert!(!root.join(cloudsync_base::model::WORK).exists());
        assert!(!state.join("instance.lock").exists());
        let w=cloudsync_base::model::Workspace::open(&root,&state)?;
        let before=fs::read_dir(&state)?.count();
        let inspection=r.inspect_registered_family("fixture",&root,&state,F::CloudSync)?;
        inspection.verify_current()?;
        inspection.verify_runtime_mode("direct",false)?;
        assert!(inspection.verify_runtime_mode("wps",false).is_err());
        assert!(inspection.verify_runtime_mode("direct",true).is_err());
        assert_eq!(fs::read_dir(&state)?.count(),before);
        assert!(r.inspect_registered_family("fixture",&root,&state,F::Restic).is_err());
        let owner=r.registered_family_owner("fixture",&w,F::CloudSync)?;
        owner.verify_current()?;drop(owner);drop(inspection);drop(w);
        assert!(r.register_with_family("fixture",&root,&state,"restic",false,F::Restic).is_err());
        assert_eq!(fs::read(registry.join("fixture.json"))?,bytes);
        let mut legacy:serde_json::Value=serde_json::from_slice(&bytes)?;
        legacy.as_object_mut().unwrap().remove("processor_family");
        let legacy=serde_json::to_vec(&legacy)?;fs::write(registry.join("fixture.json"),&legacy)?;
        assert!(r.check_processor_family("fixture",F::CloudSync).is_err());
        assert_eq!(fs::read(registry.join("fixture.json"))?,legacy);Ok(())
    }
    fn registry_entry_names(reg:&Registry)->Result<Vec<std::ffi::OsString>>{
        let mut names=fs::read_dir(&reg.directory)?
            .map(|entry|entry.map(|entry|entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn unreadable_canonical_registration_holds_snapshot_without_restoring_backup()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;
        reg.register("existing",&root,&state,"wps",false)?;
        assert_eq!(reg.read_registry_snapshot()?.usable.len(),1);
        reg.check_reconnect("existing",&root,&state)?;
        let path=reg.directory.join("existing.json");
        let backup=path.with_extension("json.bak");
        let saved=fs::read(&path)?;
        fs::write(&backup,&saved)?;
        fs::write(&path,b"{")?;
        let names=registry_entry_names(&reg)?;
        let err=reg.retirement_status("existing").err().context("expected unreadable registration HOLD")?;
        assert_eq!(err.to_string(),"workspace registration existing is unreadable or invalid; retained");
        assert_eq!(fs::read(&path)?,b"{");
        assert_eq!(fs::read(&backup)?,saved);
        assert_eq!(registry_entry_names(&reg)?,names);
        Ok(())
    }

    #[test]
    fn unreadable_canonical_registration_blocks_disjoint_registration_without_backup()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let root=t.path().join("root");let state=t.path().join("state");
        let other_root=t.path().join("other-root");let other_state=t.path().join("other-state");
        fs::create_dir(&root)?;
        fs::create_dir(&other_root)?;
        reg.register("existing",&root,&state,"wps",false)?;
        // Disjoint registration would be permitted against a healthy snapshot.
        reg.check_reconnect("other",&other_root,&other_state)?;
        assert_eq!(reg.list()?.len(),1);
        let path=reg.directory.join("existing.json");
        fs::write(&path,b"{")?;
        let names=registry_entry_names(&reg)?;
        let expected="workspace registration existing is unreadable or invalid; retained";
        let err=reg.list().err().context("expected list HOLD")?;
        assert_eq!(err.to_string(),expected);
        let err=reg.check_reconnect("other",&other_root,&other_state).err().context("expected reconnect HOLD")?;
        assert_eq!(err.to_string(),expected);
        let err=reg.register("other",&other_root,&other_state,"wps",false).err().context("expected register HOLD")?;
        assert_eq!(err.to_string(),expected);
        assert_eq!(fs::read(&path)?,b"{");
        assert!(!reg.directory.join("other.json").exists());
        assert!(!other_state.exists());
        assert_eq!(registry_entry_names(&reg)?,names);
        Ok(())
    }

    #[test]
    fn old_registration_keeps_only_its_own_workspace_refused()->Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily as F;
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let folder=|name:&str|->Result<PathBuf>{let p=t.path().join(name);fs::create_dir(&p)?;Ok(p)};
        let around=folder("around")?;let root=folder("around/old")?;let state=t.path().join("old-index");
        let other=folder("other")?;let other_state=t.path().join("other-index");
        reg.register("old",&root,&state,"wps",false)?;
        reg.register("other",&other,&other_state,"wps",false)?;
        // The format before processor families, still named by its own file.
        let path=reg.directory.join("old.json");
        let mut old:serde_json::Value=serde_json::from_slice(&fs::read(&path)?)?;
        old.as_object_mut().unwrap().remove("processor_family");
        let old=serde_json::to_vec(&old)?;fs::write(&path,&old)?;

        let fresh=folder("fresh")?;
        let pending=reg.clone().begin_fresh_family_registration("fresh",&fresh,&t.path().join("fresh-index"),"wps",false,F::CloudSync)?;
        reg.save_new(&pending.record)?;drop(pending);
        assert_eq!(reg.retirement_status("fresh")?,"active");
        fs::write(other.join("a.txt"),b"other")?;
        assert_eq!(reg.select(&other.join("a.txt"))?.workspace.profile,"other");
        reg.check_reconnect("other",&other,&other_state)?;

        // The old workspace is refused by name, never taken for unregistered.
        for error in [reg.retirement_status("old").err(),reg.check_processor_family("old",F::CloudSync).err(),
            reg.check_reconnect("old",&root,&state).err(),reg.check_desktop_detach("old",&root,Some(&state),"wps").err(),
            reg.admit_desktop_profile("old").err(),reg.list().err()]{
            let text=format!("{:#}",error.context("old registration was accepted")?);
            assert!(text.contains("workspace registration old is unreadable or invalid; retained")&&text.contains("old.json")
                &&text.contains(&root.canonicalize()?.display().to_string()),"{text}");
        }
        fs::write(root.join("a.txt"),b"old")?;
        assert!(reg.select(&root.join("a.txt")).is_err());

        // Its folders stay protected: same, inside, around, and after a move.
        fs::create_dir(root.join("inside"))?;
        let refused=|root:&Path,state:&Path|->Result<()>{
            let error=reg.clone().begin_fresh_family_registration("again",root,state,"wps",false,F::CloudSync).err().context("overlap was accepted")?;
            assert!(format!("{error:#}").contains("overlaps desktop profile old"),"{error:#}");
            assert!(reg.check_direct_fresh("again",root,state).is_err());Ok(())
        };
        let unused=t.path().join("unused");let free=folder("free")?;
        refused(&root,&unused)?;
        refused(&root.join("inside"),&unused)?;
        refused(&around,&unused)?;
        refused(&free,&state)?;
        refused(&free,&root.join("inside/index"))?;
        let moved=t.path().join("moved");fs::rename(&root,&moved)?;
        refused(&moved,&unused)?;
        refused(&moved.join("inside"),&unused)?;
        assert!(!unused.exists());
        assert_eq!(fs::read(&path)?,old);

        // Nothing can be compared with unknown folders. Nobody gets a new
        // folder then, while a workspace that already has its own goes on.
        fs::write(&path,b"{")?;
        assert!(reg.clone().begin_fresh_family_registration("again",&free,&unused,"wps",false,F::CloudSync).is_err());
        assert!(reg.check_direct_fresh("again",&free,&unused).is_err());
        assert!(!unused.exists());
        reg.check_reconnect("other",&other,&other_state)?;
        assert!(reg.check_reconnect("other",&free,&unused).is_err());
        assert_eq!(reg.select(&other.join("a.txt"))?.workspace.profile,"other");
        assert_eq!(fs::read(&path)?,b"{");
        Ok(())
    }

    #[test]
    fn onedrive_requires_ordinary_workspace_and_external_config(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");
        let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        let inside=root.join("storage.json");
        let outside=t.path().join("storage.json");
        fs::write(&inside,b"{}").unwrap();
        fs::write(&outside,b"{}").unwrap();
        assert!(check_onedrive_storage(&root,&state,&inside).is_err());
        assert!(check_onedrive_storage(&root,&root.join("index"),&outside).is_err());
        check_onedrive_storage(&root,&state,&outside).unwrap();
        assert!(valid_mode("onedrive",false)&&!valid_mode("onedrive",true));
    }
    #[test]
    fn google_drive_registry_is_ordinary_and_storage_stays_outside(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let root=t.path().join("root");
        let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        let storage=t.path().join("storage.json");
        let inside=root.join("config.json");
        fs::write(&storage,b"{}").unwrap();
        fs::write(&inside,b"{}").unwrap();
        assert!(check_google_drive_storage(&root,&inside).is_err());
        check_google_drive_storage(&root,&storage).unwrap();
        assert!(reg.register("drive",&root,&state,"google-drive",true).is_err());
        reg.register("drive",&root,&state,"google-drive",false).unwrap();
        let record=reg.select(&inside).unwrap().workspace;
        assert_eq!(record.mode,"google-drive");
        assert!(!record.cloud);
        assert!(reg.register("other",&root,&t.path().join("other"),"wps",false).is_err());
    }
    #[test]
    fn exact_internal_index_is_only_overlap_exception(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let root=t.path().join("one");let other=t.path().join("two");
        fs::create_dir(&root).unwrap();fs::create_dir(&other).unwrap();
        let state=root.join(cloudsync_base::model::WORK).join(cloudsync_base::model::INTERNAL_INDEX);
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
        let pending=Registry{directory:directory.clone(),user_scope:None}.begin_direct_registration("fixture",&root,&state).unwrap();
        assert!(!record.exists());drop(pending);assert!(!record.exists());
        let pending=Registry{directory:directory.clone(),user_scope:None}.begin_direct_registration("fixture",&root,&state).unwrap();
        assert!(!record.exists());drop(pending);assert!(!record.exists());
    }
    #[test]
    fn prior_direct_registration_missing_index_is_retained(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let directory=t.path().join("registry");
        fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        let registry=Registry{directory:directory.clone(),user_scope:None};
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
    #[test]
    fn retirement_retains_files_index_and_binding_and_fences_startup(){
        let t=tempfile::tempdir().unwrap();
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
        let reopened=Registry{directory:reg.directory.clone(),user_scope:None};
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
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
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"wps",true).unwrap();
        let record=reg.directory.join("fixture.json");let raw=fs::read(&record).unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&raw).unwrap().get("retired").is_none());
        assert!(reg.retire_with("fixture",&root,&state,|_|->Result<()>{panic!("cloud must not qualify")}).is_err());
        assert_eq!(fs::read(&record).unwrap(),raw);
        assert_eq!(reg.retirement_status("fixture").unwrap(),"active");
        assert_eq!(reg.retirement_status("unknown").unwrap(),"unregistered");
        let empty=Registry{directory:t.path().join("empty-registry"),user_scope:None};
        assert_eq!(empty.retirement_status("fixture").unwrap(),"unregistered");
        assert!(!empty.directory.exists());
        fs::create_dir(&empty.directory).unwrap();
        assert_eq!(empty.retirement_status("fixture").unwrap(),"unregistered");
        assert!(fs::read_dir(&empty.directory).unwrap().next().is_none());
    }
    #[test]
    fn retiring_one_workspace_preserves_sibling_roots_and_blocks_cross_adoption()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        let alpha_root=t.path().join("alpha-root");
        let alpha_state=t.path().join("alpha-state");
        let beta_root=t.path().join("beta-root");
        let beta_state=t.path().join("beta-state");
        fs::create_dir(&alpha_root)?;
        fs::create_dir(&beta_root)?;
        reg.register("alpha",&alpha_root,&alpha_state,"direct",false)?;
        reg.register("beta",&beta_root,&beta_state,"wps",false)?;
        fs::write(alpha_root.join("alpha.txt"),b"alpha-kept")?;
        fs::write(alpha_state.join("direct.db"),b"alpha-index")?;
        fs::write(beta_root.join("beta.txt"),b"beta-untouched")?;
        fs::write(beta_state.join("wps-sync.db"),b"beta-index")?;
        let beta_record_before=fs::read(reg.directory.join("beta.json"))?;
        reg.retire_with("alpha",&alpha_root,&alpha_state,|_|Ok(()))?;
        assert_eq!(reg.retirement_status("alpha")?,"retired");
        assert_eq!(reg.retirement_status("beta")?,"active");
        assert_eq!(fs::read(reg.directory.join("beta.json"))?,beta_record_before);
        assert_eq!(fs::read(alpha_root.join("alpha.txt"))?,b"alpha-kept");
        assert_eq!(fs::read(alpha_state.join("direct.db"))?,b"alpha-index");
        assert_eq!(fs::read(beta_root.join("beta.txt"))?,b"beta-untouched");
        assert_eq!(fs::read(beta_state.join("wps-sync.db"))?,b"beta-index");
        assert!(reg.select(&alpha_root.join("alpha.txt")).is_err());
        assert_eq!(reg.select(&beta_root.join("beta.txt"))?.workspace.profile,"beta");
        let beta_lease=reg.admit_desktop_profile("beta")?;
        drop(beta_lease);
        let fresh_state=t.path().join("gamma-state");
        let fresh_root=t.path().join("gamma-root");
        fs::create_dir(&fresh_root)?;
        assert!(reg.register("gamma",&alpha_root,&fresh_state,"direct",false).is_err());
        assert!(reg.register("gamma",&beta_root,&fresh_state,"direct",false).is_err());
        assert!(reg.register("gamma",&fresh_root,&alpha_state,"direct",false).is_err());
        assert!(reg.register("gamma",&fresh_root,&beta_state,"direct",false).is_err());
        assert!(reg.check_reconnect("beta",&alpha_root,&beta_state).is_err());
        #[cfg(windows)]
        {
            assert!(reg.prepare_wps_recovery_target("beta",&beta_root,&beta_state,&alpha_root).is_err());
            assert!(reg.prepare_wps_recovery_target("beta",&beta_root,&beta_state,&beta_root).is_err());
            let recovery_parent=t.path().join("recovery-parent");
            fs::create_dir(&recovery_parent)?;
            let target=reg.prepare_wps_recovery_target("beta",&beta_root,&beta_state,&recovery_parent)?;
            assert!(target.path().starts_with(recovery_parent.canonicalize()?));
            assert!(!target.path().exists());
        }
        assert_eq!(fs::read(beta_root.join("beta.txt"))?,b"beta-untouched");
        assert_eq!(fs::read(alpha_root.join("alpha.txt"))?,b"alpha-kept");
        Ok(())
    }
    #[test]
    fn repair_legacy_registration_upgrades_valid_v0_and_refuses_corrupt_or_drifted()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=Registry{directory:t.path().join("registry"),user_scope:None};
        for (name,mode) in [("wps-old","wps"),("direct-old","direct"),("od-old","onedrive"),("gd-old","google-drive"),("nat-old","native")]{
            let root=t.path().join(format!("{name}-root"));let state=t.path().join(format!("{name}-state"));
            fs::create_dir(&root)?;fs::create_dir(&state)?;
            reg.register(name,&root,&state,mode,false)?;
            let path=reg.directory.join(format!("{name}.json"));
            let mut val:serde_json::Value=serde_json::from_slice(&fs::read(&path)?)?;
            val.as_object_mut().unwrap().remove("processor_family");
            val.as_object_mut().unwrap().remove("schema_version");
            let legacy_bytes=serde_json::to_vec(&val)?;
            fs::write(&path,&legacy_bytes)?;
            assert!(reg.retirement_status(name).is_err(),"read-only status must keep legacy v1 held");
            assert_eq!(fs::read(&path)?,legacy_bytes);
            assert!(matches!(reg.inspect_schema_upgrade(name)?,WorkspaceUpgradeDecision::Upgradeable{from_version:1,to_version:3}));
            match reg.repair_legacy_registration(name)?{
                LegacyRegistrationRepair::Repaired(r)=>{
                    assert_eq!(r.schema_version,CURRENT_WORKSPACE_SCHEMA_VERSION);
                    assert_eq!(r.mode,mode);
                    assert_eq!(r.processor_family,cloudsync_base::processor_family::ProcessorFamily::CloudSync);
                }
                LegacyRegistrationRepair::AlreadyValid(_)=>panic!("expected Repaired for {name}"),
            }
            assert_eq!(reg.retirement_status(name)?,"active");
            let bak=reg.directory.join(format!("{name}.json.pre-upgrade-v1.bak"));
            assert_eq!(fs::read(&bak)?,legacy_bytes);
            let saved_json:serde_json::Value=serde_json::from_slice(&fs::read(&path)?)?;
            assert_eq!(saved_json.get("schema_version").and_then(serde_json::Value::as_u64),Some(CURRENT_WORKSPACE_SCHEMA_VERSION as u64));
            assert!(matches!(reg.repair_legacy_registration(name)?,LegacyRegistrationRepair::AlreadyValid(_)));
        }
        // Unversioned v2 (has processor_family, missing schema_version) is strictly rejected at runtime
        // and cleanly upgraded to explicit v3 via the upgrade chain.
        let v2root=t.path().join("v2-root");let v2state=t.path().join("v2-state");
        fs::create_dir(&v2root)?;fs::create_dir(&v2state)?;
        reg.register("v2-old",&v2root,&v2state,"wps",false)?;
        let v2path=reg.directory.join("v2-old.json");
        let mut v2val:serde_json::Value=serde_json::from_slice(&fs::read(&v2path)?)?;
        v2val.as_object_mut().unwrap().remove("schema_version");
        let v2bytes=serde_json::to_vec(&v2val)?;fs::write(&v2path,&v2bytes)?;
        assert!(reg.retirement_status("v2-old").is_err(),"missing schema_version must be strictly rejected at runtime");
        assert!(matches!(reg.inspect_schema_upgrade("v2-old")?,WorkspaceUpgradeDecision::Upgradeable{from_version:2,to_version:3}));
        assert!(matches!(reg.upgrade_workspace_schema("v2-old")?,WorkspaceSchemaUpgradeOutcome::Upgraded{from_version:2,to_version:3,..}));
        assert_eq!(fs::read(reg.directory.join("v2-old.json.pre-upgrade-v2.bak"))?,v2bytes);
        assert_eq!(reg.retirement_status("v2-old")?,"active");
        // Retired legacy v1 record preserves retired flag without requiring existing root
        let rroot=t.path().join("ret-root");let rstate=t.path().join("ret-state");
        fs::create_dir(&rroot)?;fs::create_dir(&rstate)?;
        reg.register("ret-old",&rroot,&rstate,"wps",false)?;
        let rpath=reg.directory.join("ret-old.json");
        let mut rval:serde_json::Value=serde_json::from_slice(&fs::read(&rpath)?)?;
        rval.as_object_mut().unwrap().remove("processor_family");
        rval.as_object_mut().unwrap().remove("schema_version");
        rval.as_object_mut().unwrap().insert("retired".into(),serde_json::json!(true));
        fs::write(&rpath,serde_json::to_vec(&rval)?)?;
        fs::remove_dir_all(&rroot)?;
        assert!(matches!(reg.repair_legacy_registration("ret-old")?,LegacyRegistrationRepair::Repaired(r) if r.retired));
        assert_eq!(reg.retirement_status("ret-old")?,"retired");

        // Unsupported schema versions (0, 99) and legacy Restic v1 require rebuild with zero mutation
        for (uname,ver) in [("ver-zero",0u32),("ver-future",99u32)]{
            let uroot=t.path().join(format!("{uname}-root"));let ustate=t.path().join(format!("{uname}-state"));
            fs::create_dir(&uroot)?;fs::create_dir(&ustate)?;
            reg.register(uname,&uroot,&ustate,"wps",false)?;
            let upath=reg.directory.join(format!("{uname}.json"));
            let mut uval:serde_json::Value=serde_json::from_slice(&fs::read(&upath)?)?;
            uval.as_object_mut().unwrap().insert("schema_version".into(),serde_json::json!(ver));
            let ubytes=serde_json::to_vec(&uval)?;fs::write(&upath,&ubytes)?;
            assert!(reg.retirement_status(uname).is_err(),"unsupported schema version must be held");
            assert!(matches!(reg.inspect_schema_upgrade(uname)?,WorkspaceUpgradeDecision::RebuildRequired{detected_version:Some(v),..} if v==ver));
            assert!(matches!(reg.upgrade_workspace_schema(uname)?,WorkspaceSchemaUpgradeOutcome::RebuildRequired{detected_version:Some(v),..} if v==ver));
            assert_eq!(fs::read(&upath)?,ubytes);
        }
        let rsroot=t.path().join("rs-root");let rsstate=t.path().join("rs-state");
        fs::create_dir(&rsroot)?;fs::create_dir(&rsstate)?;
        reg.register("rs-old",&rsroot,&rsstate,"wps",false)?;
        let rspath=reg.directory.join("rs-old.json");
        let mut rsval:serde_json::Value=serde_json::from_slice(&fs::read(&rspath)?)?;
        rsval.as_object_mut().unwrap().insert("mode".into(),serde_json::json!("restic"));
        rsval.as_object_mut().unwrap().remove("processor_family");
        rsval.as_object_mut().unwrap().remove("schema_version");
        let rsbytes=serde_json::to_vec(&rsval)?;fs::write(&rspath,&rsbytes)?;
        assert!(matches!(reg.upgrade_workspace_schema("rs-old")?,WorkspaceSchemaUpgradeOutcome::RebuildRequired{detected_version:Some(1),..}));
        assert_eq!(fs::read(&rspath)?,rsbytes);

        let eroot=t.path().join("extra-root");let estate=t.path().join("extra-state");
        fs::create_dir(&eroot)?;fs::create_dir(&estate)?;
        reg.register("extra",&eroot,&estate,"wps",false)?;
        let epath=reg.directory.join("extra.json");
        let mut eval:serde_json::Value=serde_json::from_slice(&fs::read(&epath)?)?;
        eval.as_object_mut().unwrap().remove("processor_family");
        eval.as_object_mut().unwrap().remove("schema_version");
        eval.as_object_mut().unwrap().insert("unknown_field".into(),serde_json::json!(1));
        let ebytes=serde_json::to_vec(&eval)?;fs::write(&epath,&ebytes)?;
        assert!(matches!(reg.upgrade_workspace_schema("extra")?,WorkspaceSchemaUpgradeOutcome::RebuildRequired{..}));
        assert!(reg.repair_legacy_registration("extra").is_err());
        assert_eq!(fs::read(&epath)?,ebytes);

        let droot=t.path().join("drift-root");let dstate=t.path().join("drift-state");
        fs::create_dir(&droot)?;fs::create_dir(&dstate)?;
        reg.register("drift",&droot,&dstate,"wps",false)?;
        let dpath=reg.directory.join("drift.json");
        let mut dval:serde_json::Value=serde_json::from_slice(&fs::read(&dpath)?)?;
        dval.as_object_mut().unwrap().remove("processor_family");
        dval.as_object_mut().unwrap().remove("schema_version");
        let dbytes=serde_json::to_vec(&dval)?;fs::write(&dpath,&dbytes)?;
        fs::remove_dir_all(&droot)?;
        assert!(reg.repair_legacy_registration("drift").is_err());
        assert_eq!(fs::read(&dpath)?,dbytes);

        // Corrupt JSON fails closed untouched (placed last so sibling registration checks remain strict)
        let bad=reg.directory.join("bad.json");fs::write(&bad,b"{")?;
        assert!(matches!(reg.upgrade_workspace_schema("bad")?,WorkspaceSchemaUpgradeOutcome::RebuildRequired{..}));
        assert!(reg.repair_legacy_registration("bad").is_err());
        assert_eq!(fs::read(&bad)?,b"{");
        Ok(())
    }
}



#[cfg(test)]
mod renamed_binding_tests;
