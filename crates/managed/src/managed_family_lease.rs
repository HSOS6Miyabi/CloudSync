// Candidate only: product caller owns the common registered workspace lease.
// This is a consumer of the common family authority, not a new authority.
use anyhow::{ensure, Context, Result};
use std::path::{Path, PathBuf};
use cloudsync_base::{managed_local_security as security,model::Workspace,processor_family::ProcessorFamily};
use cloudsync_engine::processor_family_gate::{RegisteredWorkspaceRoute, VerifiedProcessorFamily};
use cloudsync_store::remote_store::Config;

pub struct ManagedFamilyLease {
    workspace: Workspace,
    family: Option<VerifiedProcessorFamily>,
    config: Config,
    repository: PathBuf,
    fresh_repository: bool,
    empty_creation: bool,
}

fn configured_repository(config: &Config, fresh_repository: bool) -> Result<PathBuf> {
    config.require_processor_family(ProcessorFamily::CloudSync)?;
    ensure!(config.backend == "local", "managed local requires actual local storage");
    ensure!(!config.credentials.contains_key("root"), "ambiguous local destination");
    let root = Path::new(config.options.get("root").context("local storage root required")?);
    if fresh_repository { security::new_path(root) } else { security::existing_dir(root) }
}

/// Side-effect-free, proof-pinned route request, not a family token.
pub struct ManagedFamilyPreflight {
    route: RegisteredWorkspaceRoute, config: Config,
    root: PathBuf, state: PathBuf, repository: PathBuf,
    fresh_enrollment: bool, fresh_repository: bool, empty_creation: bool,
    root_id:String, state_anchor_id:String, repository_anchor_id:String,
}
impl ManagedFamilyPreflight {
    pub fn new(
        route: RegisteredWorkspaceRoute,
        config: Config,
        workspace: &Path,
        state: &Path,
        repository: Option<&Path>,
        mode: &str,
        fresh_enrollment: bool,
        fresh_repository: bool,
        require_empty_workspace: bool,
    ) -> Result<Self> {
        ensure!(mode=="managed-local","Managed operations require the registered managed-local mode");
        ensure!(!fresh_repository || fresh_enrollment, "new repository requires fresh enrollment");
        route.require_requested(workspace, state, mode, false, ProcessorFamily::CloudSync)?;
        if fresh_enrollment { route.require_fresh()?; } else { route.require_existing()?; }
        let expected = configured_repository(&config, fresh_repository)?;
        ensure!(!fresh_enrollment || repository.is_some(), "fresh managed operation needs explicit repository");
        if let Some(repository) = repository {
            let requested = if fresh_repository { security::new_path(repository)? } else { security::existing_dir(repository)? };
            ensure!(expected == requested, "managed repository differs from registered storage destination");
        }
        if require_empty_workspace { ensure!(fresh_enrollment, "empty workspace is creation-only");
            ensure!(std::fs::read_dir(security::existing_dir(workspace)?)?.next().is_none(), "new managed workspace must be empty before owner creation");
        }
        let canonical_root = security::existing_dir(workspace)?;
        let canonical_state = if fresh_enrollment { security::new_path(state)? } else { security::existing_dir(state)? };
        let disjoint = |a: &Path, b: &Path| {
            let a = a.to_string_lossy().to_lowercase();
            let b = b.to_string_lossy().to_lowercase();
            !Path::new(&a).starts_with(Path::new(&b)) && !Path::new(&b).starts_with(Path::new(&a))
        };
        ensure!(disjoint(&canonical_root, &canonical_state)
            && disjoint(&canonical_root, &expected) && disjoint(&canonical_state, &expected),
            "managed workspace, state and repository must be disjoint");
        let state_parent = canonical_state.parent().context("managed state parent")?;
        let root_id = security::identity(&canonical_root, true)?;
        let state_parent_id = security::identity(state_parent, true)?;
        ensure!(root_id.split(':').next() == state_parent_id.split(':').next(),
            "managed workspace and state require same native volume");

        let state_anchor=if fresh_enrollment{state_parent}else{canonical_state.as_path()};
        let repository_anchor=if fresh_repository{expected.parent().context("repository parent")?}else{expected.as_path()};
        let state_anchor_id=security::identity(state_anchor,true)?;
        let repository_anchor_id=security::identity(repository_anchor,true)?;
        Ok(Self { route, config, root: canonical_root, state: canonical_state,
            repository: expected, fresh_enrollment, fresh_repository, empty_creation: require_empty_workspace,root_id,state_anchor_id,repository_anchor_id })
    }
    pub(crate) fn require_ordinary_creation(&self, fresh_repository: bool) -> Result<()> {
        ensure!(self.fresh_enrollment && self.fresh_repository == fresh_repository && self.empty_creation,
            "ordinary Managed creation requires exact empty-workspace enrollment intent");
        Ok(())
    }
    pub(crate) fn require_selected_creation(&self)->Result<()>{
        ensure!(self.fresh_enrollment && self.fresh_repository && !self.empty_creation,
            "selected Managed layout requires exact fresh registered repository");
        Ok(())
    }
    pub(crate) fn root(&self)->&Path { &self.root }
    #[doc(hidden)] pub fn state(&self)->&Path { &self.state }
    pub(crate) fn repository(&self)->&Path { &self.repository }
    pub fn open_existing(self) -> Result<ManagedFamilyLease> {
        ensure!(!self.fresh_enrollment,"existing Managed operation cannot consume fresh enrollment");
        self.open()
    }
    /// Auxiliary read/control route that verifies the registered CloudSync
    /// owner without taking the exclusive writer lock, so status/control/cold-read
    /// commands can observe a running background worker.
    pub fn open_shared_existing(self) -> Result<ManagedFamilyLease> {
        ensure!(!self.fresh_enrollment,"shared existing Managed operation cannot consume fresh enrollment");
        let Self{route,config,root:canonical_root,state:canonical_state,repository:expected,
            root_id,state_anchor_id,repository_anchor_id,..}=self;
        ensure!(security::identity(&canonical_root,true)?==root_id
            && security::identity(&canonical_state,true)?==state_anchor_id
            && security::identity(&expected,true)?==repository_anchor_id
            && configured_repository(&config,false)?==expected,
            "managed preflight native scope changed before shared open");
        let workspace=route.open_shared_existing(&config)?;
        ensure!(security::identity(&canonical_root,true)?==root_id
            && security::identity(&canonical_state,true)?==state_anchor_id
            && security::identity(&expected,true)?==repository_anchor_id,
            "managed preflight native scope changed after shared open");
        ensure!(workspace.root == canonical_root && workspace.state == canonical_state,
            "managed shared route returned different canonical roots");
        security::private_dir(&workspace.state)?;
        let this=ManagedFamilyLease{workspace,family:None,config,repository:expected,fresh_repository:false,empty_creation:false};
        this.verify_owner()?;
        Ok(this)
    }
    pub(crate) fn open(self) -> Result<ManagedFamilyLease> {
        let Self{route,config,root:canonical_root,state:canonical_state,repository:expected,
            fresh_enrollment,fresh_repository,empty_creation:require_empty_workspace,root_id,state_anchor_id,repository_anchor_id}=self;
        if require_empty_workspace {
            ensure!(std::fs::read_dir(&canonical_root)?.next().is_none(), "new managed workspace changed before owner creation");
        }
        let state_anchor=if fresh_enrollment{canonical_state.parent().context("state parent")?}else{canonical_state.as_path()};
        let repository_anchor=if fresh_repository{expected.parent().context("repository parent")?}else{expected.as_path()};
        ensure!(security::identity(&canonical_root,true)?==root_id
            && security::identity(state_anchor,true)?==state_anchor_id
            && security::identity(repository_anchor,true)?==repository_anchor_id
            && configured_repository(&config,fresh_repository)?==expected,
            "managed preflight native scope changed before owner creation");
        let (workspace, family) = route.open(&config)?;
        ensure!(security::identity(&canonical_root,true)?==root_id
            && security::identity(state_anchor,true)?==state_anchor_id
            && security::identity(repository_anchor,true)?==repository_anchor_id,
            "managed preflight native scope changed after owner creation");
        ensure!(workspace.root == canonical_root && workspace.state == canonical_state,
            "managed route returned different canonical roots");
        family.cloudsync()?;
        ensure!(family.was_fresh_enrollment() == fresh_enrollment, "managed creation route mismatch");
        security::private_dir(&workspace.state)?;
        if fresh_enrollment { family.verify_fresh_authority_only(&workspace, &config)?; }
        let this = ManagedFamilyLease { workspace, family: Some(family), config, repository: expected, fresh_repository, empty_creation: require_empty_workspace };
        this.verify_owner()?;
        Ok(this)
    }
 }
impl ManagedFamilyLease {
    pub(crate) fn workspace(&self) -> &Workspace { &self.workspace }
    pub(crate) fn repository(&self) -> &Path { &self.repository }
    pub(crate) fn require_creation(&self, fresh_repository: bool) -> Result<()> {
        let family=self.family.as_ref().context("exclusive managed owner required for creation")?;
        ensure!(family.was_fresh_enrollment() && self.fresh_repository == fresh_repository
            && self.empty_creation, "ordinary Managed initialization requires exact fresh empty owner/repository intent");
        family.verify_fresh_authority_only(&self.workspace, &self.config)?;
        // Only the common Workspace's own reserved work directory may
        // have appeared since the explicit empty preflight.
        for entry in std::fs::read_dir(&self.workspace.root)? {
            ensure!(entry?.path() == self.workspace.work, "managed workspace changed after enrollment");
        }
        self.verify_owner()
    }
    pub(crate) fn require_existing(&self) -> Result<()> {
        if let Some(family)=&self.family{
            ensure!(!family.was_fresh_enrollment(), "existing managed operation cannot consume fresh enrollment");
        }
        self.verify_owner()
    }
    /// The fixed layout child keeps legacy layout-specific exact-name
    /// checks independent of the common authority DB. It never has its own
    /// processor-family enrollment. Existing state-only roots are not adopted.
    pub(crate) fn create_layout(&self)->Result<PathBuf>{
        let family=self.family.as_ref().context("exclusive managed owner required for layout creation")?;
        ensure!(family.was_fresh_enrollment() && self.fresh_repository && !self.empty_creation,
            "new selected layout requires fresh registered repository");
        family.verify_fresh_authority_only(&self.workspace,&self.config)?;
        let path=self.workspace.state.join("managed-layout");
        let checked=security::new_path(&path)?;
        ensure!(checked==path,"managed layout path changed");
        security::create_private(&checked)?;
        security::private_dir(&checked)?;
        self.verify_owner()?;
        Ok(checked)
    }
    pub(crate) fn existing_layout(&self)->Result<PathBuf>{
        self.require_existing()?;
        let path=self.workspace.state.join("managed-layout");
        let existing=security::existing_dir(&path)?;
        ensure!(existing==path,"managed layout path changed");
        security::private_dir(&existing)?;
        Ok(existing)
    }
    pub(crate) fn verify_layout_scope(&self,root:&Path,state:&Path,repository:&Path)->Result<()>{
        self.verify_owner()?;
        ensure!(root==self.workspace.root&&state==self.workspace.state.join("managed-layout")&&repository==self.repository,
            "managed selected layout differs from registered owner/repository");
        security::private_dir(state)?;
        Ok(())
    }
    pub(crate) fn validate_detached_output(&self,output:&Path)->Result<()>{
        let target=security::new_path(output)?;
        let low=target.to_string_lossy().to_lowercase();
        let target=Path::new(&low);
        for root in [&self.workspace.root,&self.workspace.state,&self.repository]{
            let low=root.to_string_lossy().to_lowercase();
            let root=Path::new(&low);
            ensure!(!target.starts_with(root)&&!root.starts_with(target),"detached output intersects registered owner scope");
        }
        self.verify_owner()
    }
    /// Parent owns the registered route before spawning the child. The
    /// child receives only the existing profile and config location, and must
    /// acquire its own actual route; no credential/authority is minted here.
    pub(crate) fn verify_worker_route(&self,profile:&str,storage:&Path)->Result<Config>{
        self.require_existing()?;
        let family=self.family.as_ref().context("exclusive managed owner required for worker launch")?;
        let config=Config::read(storage)?;
        family.require_config(&config)?;
        let registry=cloudsync_engine::workspaces::Registry::user()?;
        let owner=registry.registered_family_owner(profile,&self.workspace,ProcessorFamily::CloudSync)?;
        owner.verify_runtime_mode("managed-local",false)?;
        owner.verify_current()?;
        family.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
        Ok(config)
    }
    pub(crate) fn verify_owner(&self) -> Result<()> {
        if let Some(family)=&self.family{
            family.cloudsync()?;
            family.verify_workspace(&self.workspace, &self.config)?;
        }else{
            self.workspace.verify()?;
        }
        security::private_dir(&self.workspace.state)?;
        Ok(())
    }
    // Call only after authenticated profile physical identity proof. This
    // binds its paths to the exact leased root/state and configured backend.
    pub(crate) fn verify_profile_paths(&self, root: &Path, state: &Path, repository: &Path) -> Result<()> {
        self.verify_owner()?;
        ensure!(self.workspace.root == root && self.workspace.state == state
            && self.repository == repository, "managed profile differs from registered owner/destination");
        ensure!(security::existing_dir(repository)? == self.repository, "managed repository path drift");
        Ok(())
    }
}
