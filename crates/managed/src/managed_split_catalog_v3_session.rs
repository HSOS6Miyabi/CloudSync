//! Explicit private Managed V3 profile/session first selected upload, no old
//! profile/Action/IndexDb changes and no ordinary CLI or automatic caller yet.
//! One fresh root-level raw split only; retained baseline needs requalification.
use super::*;
#[path = "managed_split_catalog_v3_cold.rs"]
pub(in super::super::super::super) mod cold;
const PROFILE_DOMAIN: &str = "managed-v3-profile";
const BASELINE_DOMAIN: &str = "managed-v3-first-baseline-observation";
const PRIVATE_QUOTA_MAX: u64 = 8 * 1024 * 1024 * 1024;
const STATE_MARKER: &str = "v3-profile-public.json";
const STATE_PROFILE: &str = "v3-profile.sealed";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PublicV3 {
    version: u32,
    binding: Binding,
    repo_id: String,
    parameters: PublicParameters,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProfileV3 {
    version: u32,
    public: PublicV3,
    public_file_id: String,
    workspace: PathBuf,
    workspace_id: String,
    state: PathBuf,
    state_id: String,
    repository: PathBuf,
    repository_id: String,
    selection: Selection,
    selection_revision: u64,
    policy_revision: u64,
    raw_part_bytes: u64,
    sync_state_id: String,
    baseline_state_id: String,
    stage_state_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BaselineObservationV3 {
    version: u32,
    generation: u64,
    context: ManifestContextV2,
    profile_scope: String,
    selection_revision: u64,
    policy_revision: u64,
    source_id: String,
    logical_size: u64,
    logical_digest: String,
    sealed_reference: ObjectRef,
    pending_digest: String,
    requires_current_requalification: bool,
}
/// Describes the verified layout actually read back by this completed first
/// selected session. It is not a persisted current grant or Explorer ACK.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in super::super::super::super) struct FirstCommittedLayoutSummaryV3 {
    pub(in super::super::super::super) data_parts: usize,
    pub(in super::super::super::super) part_bytes: u64,
    pub(in super::super::super::super) wire_bytes: u64,
    pub(in super::super::super::super) logical_bytes: u64,
    pub(in super::super::super::super) physical_members: usize,
    pub(in super::super::super::super) catalog_seal_digest: String,
    pub(in super::super::super::super) sealed_manifest_digest: String,
}
impl FirstCommittedLayoutSummaryV3 {
    fn from_verified(observed:&SelectedCommittedDataLayoutV3,part_bytes:u64)->Result<Self>{
        let layout=&observed.layout;
        ensure!(matches!(part_bytes,PART|PART_8_MIB)&&layout.catalog_generation==1
            && layout.logical_size>part_bytes&&layout.data_wire.size==layout.logical_size
            && layout.data_wire.id==layout.logical_digest&&layout.data_parts>=2
            && u64::try_from(layout.data_parts)?==layout.logical_size.div_ceil(part_bytes)
            && layout.physical_members>layout.data_parts
            && opaque(&layout.catalog_seal_digest)&&opaque(&layout.sealed_reference.id),
            "V3 verified committed layout summary differs");
        Ok(Self{data_parts:layout.data_parts,part_bytes,wire_bytes:layout.data_wire.size,
            logical_bytes:layout.logical_size,physical_members:layout.physical_members,
            catalog_seal_digest:layout.catalog_seal_digest.clone(),sealed_manifest_digest:layout.sealed_reference.id.clone()})
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(in super::super::super::super) enum FirstSessionOutcomeV3 {
    CommittedBaselineObserved {
        logical_id: String,
        proposal: String,
        generation: u64,
        baseline_digest: String,
        verified_layout: FirstCommittedLayoutSummaryV3,
    },
    HeldAfterAttempt,
}
fn fresh_id() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("V3 identity randomness: {e}"))?;
    Ok(blake3::Hash::from_bytes(bytes).to_hex().to_string())
}
fn disjoint_paths(paths: &[&Path]) -> Result<()> {
    for (i, p) in paths.iter().enumerate() {
        for q in &paths[..i] {
            ensure!(
                !p.starts_with(q) && !q.starts_with(p),
                "V3 profile roots overlap"
            );
        }
    }
    Ok(())
}
// Exact legacy Managed reserved-name predicate, copied into this new private
// V3 scope without modifying the existing Profile/IndexDb path contract.
fn reserved_v3_path(path: &str) -> bool {
    cloudsync_base::local_apply_contract::reserved(path)
        || path
            .split('/')
            .any(|p| p.eq_ignore_ascii_case(".cloudsync-work"))
        || path
            .split('/')
            .next()
            .is_some_and(|p| p.eq_ignore_ascii_case(".cloudsync-managed-state"))
        || path.split('/').any(|p| {
            let p = p.to_ascii_lowercase();
            [
                ".cloudsync-managed-stage-",
                ".cloudsync-managed-quarantine-",
            ]
            .into_iter()
            .any(|prefix| {
                p.strip_prefix(prefix)
                    .and_then(|s| s.strip_suffix(".tmp"))
                    .is_some_and(opaque)
            })
        })
}
fn explicit_selection(selection: &Selection) -> Result<()> {
    let canonical = selection
        .clone()
        .checked()
        .map_err(|_| anyhow::anyhow!("V3 profile selection invalid"))?;
    ensure!(
        &canonical == selection
            && matches!(&canonical, Selection::Only(roots) if !roots.is_empty() && roots.iter().all(|p|valid_path(p) && !p.contains('/') && p.is_ascii() && !reserved_v3_path(p))),
        "V3 explicit canonical nonreserved root-level ASCII selections required"
    );
    Ok(())
}
fn no_legacy_workspace(workspace: &Path) -> Result<()> {
    // This increment does not adopt any existing old Managed index/profile.
    absent(&workspace.join(".cloudsync-managed-state"))
}
/// Real authenticated observation source: no caller-supplied selection callback.
/// The current fixed explicit selection is loaded from the sealed profile every
/// time; future independently versioned selection edits remain separate.
pub(in super::super::super::super) struct FirstV3Session<'a, A: Authority> {
    repository: FirstLocalV3<'a, A>,
    key: CatalogKey,
    codec: ChunkManifestCodecV2,
    profile: ProfileV3,
    profile_digest: String,
    profile_file_id: String,
    workspace_lease: RootLease,
    state_lease: RootLease,
    sync_lease: RootLease,
    baseline_lease: RootLease,
    stage_lease: RootLease,
}
impl<'a, A: Authority> FirstV3Session<'a, A> {
    pub(in super::super::super::super) fn initialize(
        workspace: &Path,
        state: &Path,
        repository: &Path,
        binding: Binding,
        repo_id: &str,
        master: &str,
        selection: Selection,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
        execute: bool,
    ) -> Result<Self> {
        Self::initialize_with_part(workspace,state,repository,binding,repo_id,master,selection,authority,opt,execute,PART)
    }
    pub(in super::super::super::super) fn initialize_with_part(
        workspace: &Path,
        state: &Path,
        repository: &Path,
        binding: Binding,
        repo_id: &str,
        master: &str,
        selection: Selection,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
        execute: bool,
        part: u64,
    ) -> Result<Self> {
        let params=PublicParameters::generate(1)?;
        let key=CatalogKey::new(master,&params,&binding,repo_id)?;
        Self::initialize_with_part_prepared(workspace,state,repository,binding,repo_id,master,params,key,selection,authority,opt,execute,part)
    }
    pub(in super::super::super::super) fn initialize_with_part_prepared(
        workspace: &Path,
        state: &Path,
        repository: &Path,
        binding: Binding,
        repo_id: &str,
        master: &str,
        params:PublicParameters,
        key:CatalogKey,
        selection: Selection,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
        execute: bool,
        part: u64,
    ) -> Result<Self> {
        ensure!(raw_part_supported(part), "unsupported V3 Raw part profile");
        ensure!(
            execute && opt == SplitCatalogOptInV3::FreshInternalRepository && opaque(repo_id),
            "V3 explicit fresh profile initialization required"
        );
        explicit_selection(&selection)?;
        disjoint_paths(&[workspace, state, repository])?;
        let workspace_lease = RootLease::open(workspace)?;
        let state_lease = RootLease::open(state)?;
        no_legacy_workspace(workspace)?;
        ensure!(
            fs::read_dir(state)?.next().is_none(),
            "V3 profile state must be fresh and empty"
        );
        absent(repository)?;
        let public = PublicV3 {
            version: 3,
            binding: binding.clone(),
            repo_id: repo_id.to_owned(),
            parameters: params.clone(),
        };
        let repo = FirstLocalV3::initialize(repository, binding.clone(), repo_id, authority, opt)?;
        workspace_lease.verify()?;
        state_lease.verify()?;
        for name in ["v3-sync-state", "v3-baselines", "stage"] {
            security::create_private(&state.join(name))?;
        }
        let public_file = HeldBlob::create(
            state.join(STATE_MARKER),
            &state_lease,
            &serde_json::to_vec(&public)?,
        )?;
        let profile = ProfileV3 {
            version: 3,
            public,
            public_file_id: public_file.id.clone(),
            workspace: workspace.to_owned(),
            workspace_id: security::identity(workspace, true)?,
            state: state.to_owned(),
            state_id: security::identity(state, true)?,
            repository: repo.base.root.clone(),
            repository_id: repo.base.identity.clone(),
            selection,
            selection_revision: 1,
            policy_revision: 1,
            raw_part_bytes: part,
            sync_state_id: security::identity(&state.join("v3-sync-state"), true)?,
            baseline_state_id: security::identity(&state.join("v3-baselines"), true)?,
            stage_state_id: security::identity(&state.join("stage"), true)?,
        };
        let sealed = key.seal(PROFILE_DOMAIN, repo_id, &profile)?;
        let profile_file = HeldBlob::create(state.join(STATE_PROFILE), &state_lease, &sealed)?;
        drop(profile_file);
        drop(public_file);
        drop(repo);
        Self::open(state, master, authority, opt)
    }
    pub(in super::super::super::super) fn open(
        state: &Path,
        master: &str,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
    ) -> Result<Self> {
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository,
            "V3 explicit profile open required"
        );
        let state_lease = RootLease::open(state)?;
        let (public_file, public_bytes) = HeldBlob::reopen(state.join(STATE_MARKER), &state_lease)?;
        let public: PublicV3 = serde_json::from_slice(&public_bytes)?;
        ensure!(
            public.version == 3
                && opaque(&public.repo_id)
                && public.parameters.scheme == 1
                && public.parameters.key_version == 1
                && public.parameters.salt != [0; 32],
            "V3 public profile invalid"
        );
        let key = CatalogKey::new(master, &public.parameters, &public.binding, &public.repo_id)?;
        let codec = ChunkManifestCodecV2::new(
            master,
            &public.parameters,
            &public.binding,
            &public.repo_id,
        )?;
        let (profile_file, wire) = HeldBlob::reopen(state.join(STATE_PROFILE), &state_lease)?;
        let profile: ProfileV3 = key.open(PROFILE_DOMAIN, &public.repo_id, &wire)?;
        ensure!(
            profile.version == 3
                && profile.public == public
                && profile.public_file_id == public_file.id
                && profile.state == state
                && profile.state_id == security::identity(state, true)?
                && profile.selection_revision == 1
                && profile.policy_revision == 1
                && raw_part_supported(profile.raw_part_bytes),
            "V3 sealed profile/root differs"
        );
        explicit_selection(&profile.selection)?;
        disjoint_paths(&[&profile.workspace, &profile.state, &profile.repository])?;
        let workspace_lease = RootLease::open(&profile.workspace)?;
        no_legacy_workspace(&profile.workspace)?;
        let sync_lease = RootLease::open(&state.join("v3-sync-state"))?;
        let baseline_lease = RootLease::open(&state.join("v3-baselines"))?;
        let stage_lease = RootLease::open(&state.join("stage"))?;
        let repository = FirstLocalV3::open(
            &profile.repository,
            public.binding.clone(),
            &public.repo_id,
            authority,
            opt,
        )?;
        ensure!(
            repository.base.identity == profile.repository_id
                && security::identity(&profile.workspace, true)? == profile.workspace_id
                && security::identity(&state.join("v3-sync-state"), true)? == profile.sync_state_id
                && security::identity(&state.join("v3-baselines"), true)?
                    == profile.baseline_state_id
                && security::identity(&state.join("stage"), true)? == profile.stage_state_id,
            "V3 physical profile binding differs"
        );
        let this = Self {
            repository,
            key,
            codec,
            profile,
            profile_digest: profile_file.digest.clone(),
            profile_file_id: profile_file.id.clone(),
            workspace_lease,
            state_lease,
            sync_lease,
            baseline_lease,
            stage_lease,
        };
        drop(profile_file);
        drop(public_file);
        this.observe()?;
        Ok(this)
    }
    fn observe(&self) -> Result<SelectionObservationV3> {
        exact_names(
            &self.profile.state,
            &[
                STATE_MARKER,
                STATE_PROFILE,
                "v3-sync-state",
                "v3-baselines",
                "stage",
            ],
        )?;
        self.workspace_lease.verify()?;
        self.state_lease.verify()?;
        self.sync_lease.verify()?;
        self.baseline_lease.verify()?;
        self.stage_lease.verify()?;
        self.repository.guard(&self.key)?;
        no_legacy_workspace(&self.profile.workspace)?;
        let (public_file, public_bytes) =
            HeldBlob::reopen(self.profile.state.join(STATE_MARKER), &self.state_lease)?;
        let public: PublicV3 = serde_json::from_slice(&public_bytes)?;
        let (profile_file, wire) =
            HeldBlob::reopen(self.profile.state.join(STATE_PROFILE), &self.state_lease)?;
        let profile: ProfileV3 =
            self.key
                .open(PROFILE_DOMAIN, &self.profile.public.repo_id, &wire)?;
        ensure!(
            public == self.profile.public
                && public_file.id == self.profile.public_file_id
                && profile == self.profile
                && profile_file.id == self.profile_file_id
                && profile_file.digest == self.profile_digest,
            "V3 authenticated current profile changed"
        );
        explicit_selection(&profile.selection)?;
        Ok(SelectionObservationV3 {
            binding: profile.public.binding,
            repo_id: profile.public.repo_id,
            profile_scope: self.profile_digest.clone(),
            selection_revision: profile.selection_revision,
            selection: profile.selection,
            policy_revision: profile.policy_revision,
            excluded: false,
        })
    }
    /// Manual trigger for first selected fresh V3 ordinary source only. It is
    /// not the old sync_once nor a second-generation or replacement route.
    pub(in super::super::super::super) fn sync_first(
        &self,
        logical_path: &str,
        execute: bool,
    ) -> Result<FirstSessionOutcomeV3> {
        ensure!(execute, "V3 explicit first selected sync execute required");
        self.repository.first_empty(&self.key)?;
        let observation = self.observe()?;
        let ctx = ManifestContextV2 {
            binding: observation.binding.clone(),
            repo_id: observation.repo_id.clone(),
            logical_id: fresh_id()?,
            proposal_id: fresh_id()?,
            logical_path: logical_path.to_owned(),
            expected_catalog_generation: 0,
            object_generation: 1,
        };
        scope_exact(&observation, &ctx)?;
        ensure!(
            !reserved_v3_path(logical_path)
                && self
                    .repository
                    .base
                    .path_granted(&ctx.logical_id, logical_path),
            "V3 exact selected source authority denied"
        );
        ensure!(
            fs::read_dir(self.profile.state.join("v3-baselines"))?
                .next()
                .is_none()
                && fs::read_dir(self.profile.state.join("stage"))?
                    .next()
                    .is_none(),
            "V3 first baseline/stage occupied; explicit recovery required"
        );
        // Conservative boundary only for this new experimental first route.
        // Before any pending or staging mutation, budget all known long leaves.
        use std::os::windows::ffi::OsStrExt;
        let projected_operation = self
            .profile
            .state
            .join("stage")
            .join(format!("operation-{}", &ctx.proposal_id[..32]));
        let projected = [
            projected_operation
                .join("chunks")
                .join(format!(".cloudsync-v2-group-{}", "a".repeat(32)))
                .join(format!(".cloudsync-v2-member-{}", "b".repeat(32))),
            self.profile
                .repository
                .join("logical")
                .join("a".repeat(64))
                .join("objects")
                .join("b".repeat(64)),
            self.profile
                .state
                .join("v3-sync-state")
                .join(format!("v3-pending-{}", ctx.proposal_id)),
            self.profile
                .repository
                .join("catalog-generations")
                .join(format!(".staging-v3-{}", ctx.proposal_id)),
        ];
        ensure!(
            projected
                .iter()
                .all(|p| p.as_os_str().encode_wide().count() <= 240),
            "V3 first selected private path budget HOLD"
        );
        let mut source = SelectedSourceV3::begin_with_part(
            &self.profile.workspace,
            &self.profile.state.join("v3-sync-state"),
            &ctx,
            &self.key,
            self.profile.raw_part_bytes,
            || self.observe(),
        )?;
        let quota = source
            .pending
            .logical_size
            .checked_mul(8)
            .and_then(|n| n.checked_add(1024 * 1024))
            .context("V3 per-stage quota overflow")?;
        let combined = source
            .pending
            .logical_size
            .checked_mul(24)
            .and_then(|n| n.checked_add(16 * 1024 * 1024))
            .context("V3 retained operation budget overflow")?;
        ensure!(
            quota <= PRIVATE_QUOTA_MAX
                && fs2::available_space(&self.profile.state)? >= combined
                && fs2::available_space(&self.repository.base.root)? >= combined,
            "V3 conservative private operation free-space snapshot HOLD"
        );
        let operation = self
            .profile
            .state
            .join("stage")
            .join(format!("operation-{}", &ctx.proposal_id[..32]));
        self.stage_lease.verify()?;
        security::create_private(&operation)?;
        let source_stage = operation.join("private");
        let chunks = operation.join("chunks");
        let decode = operation.join("decoded");
        for p in [&source_stage, &chunks, &decode] {
            security::create_private(p)?;
        }
        let limits = ManifestLimitsV2::current();
        let mut prepared = source.prepare(&self.codec, &source_stage, &chunks, limits, quota)?;
        let candidate = self.repository.admit_first(
            &ctx,
            &mut prepared,
            &self.codec,
            &self.key,
            limits,
            None,
            &decode,
            quota,
            quota,
        )?;
        drop(prepared);
        let outcome = self.repository.attach_selected_first(
            &mut source,
            &candidate,
            &self.key,
            &self.codec,
            limits,
            &decode,
            quota,
        )?;
        if !matches!(&outcome,FirstAttachV3::Committed{proposal,generation:1} if proposal==&ctx.proposal_id)
        {
            return Ok(FirstSessionOutcomeV3::HeldAfterAttempt);
        }
        // Verified baseline observation is itself retained/non-authoritative on
        // late failure. A later caller must requalify the exact active state.
        let finalize = (|| -> Result<FirstSessionOutcomeV3> {
            source.exact_pending(&self.key)?;
            let baseline = BaselineObservationV3 {
                version: 3,
                generation: 1,
                context: ctx.clone(),
                profile_scope: self.profile_digest.clone(),
                selection_revision: self.profile.selection_revision,
                policy_revision: self.profile.policy_revision,
                source_id: source.pending.source_id.clone(),
                logical_size: candidate.logical_size,
                logical_digest: candidate.logical_digest.clone(),
                sealed_reference: candidate.sealed_reference.clone(),
                pending_digest: source.pending_file.digest.clone(),
                requires_current_requalification: true,
            };
            self.baseline_lease.verify()?;
            let wire = self
                .key
                .seal(BASELINE_DOMAIN, &ctx.proposal_id, &baseline)?;
            let mut held = HeldBlob::create(
                self.profile
                    .state
                    .join("v3-baselines")
                    .join(format!("{}.baseline-v3", ctx.logical_id)),
                &self.baseline_lease,
                &wire,
            )?;
            ensure!(
                self.key.open::<BaselineObservationV3>(
                    BASELINE_DOMAIN,
                    &ctx.proposal_id,
                    &held.read(&self.baseline_lease)?
                )? == baseline,
                "V3 exact baseline readback differs"
            );
            // The actual selected commit readback also establishes the
            // verified Data layout. This replaces the prior full reconciliation
            // read, not an extra decode, and does not publish an Explorer badge.
            let committed=self.repository.observe_selected_committed_data_layout(
                &mut source,&self.key,&self.codec,limits,&decode,quota)?;
            ensure!(committed.layout.context==baseline.context
                && committed.layout.catalog_generation==baseline.generation
                && committed.layout.sealed_reference==baseline.sealed_reference
                && committed.layout.logical_size==baseline.logical_size
                && committed.layout.logical_digest==baseline.logical_digest
                && committed.observation.profile_scope==baseline.profile_scope
                && committed.observation.selection_revision==baseline.selection_revision
                && committed.observation.policy_revision==baseline.policy_revision
                && committed.source_id==baseline.source_id
                && committed.workspace_id==self.profile.workspace_id
                && committed.pending_digest==baseline.pending_digest,
                "V3 final selected committed layout/baseline requalification failed");
            source.exact_pending(&self.key)?;
            self.observe()?;
            held.identity(&self.baseline_lease)?;
            let verified_layout=FirstCommittedLayoutSummaryV3::from_verified(&committed,self.profile.raw_part_bytes)?;
            Ok(FirstSessionOutcomeV3::CommittedBaselineObserved {
                logical_id: ctx.logical_id.clone(),
                proposal: ctx.proposal_id.clone(),
                generation: 1,
                baseline_digest: held.digest.clone(),
                verified_layout,
            })
        })();
        Ok(finalize.unwrap_or(FirstSessionOutcomeV3::HeldAfterAttempt))
    }
}

// Explicit CLI authority is minted only from a user-provided fresh init scope or
// an authenticated persisted V3 profile. It grants no legacy/profile adoption.
struct ExplicitV3Authority {
    family: std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>,
    workspace: PathBuf,
    state: PathBuf,
    repository: PathBuf,
    workspace_id: String,
    state_id: String,
    binding: Binding,
    repo_id: String,
    selection: Selection,
    allow_init: bool,
    workspace_lease: RootLease,
    state_lease: RootLease,
}
impl ExplicitV3Authority {
    fn new(
        family: std::sync::Arc<crate::managed_local_profile::ManagedFamilyLease>,
        workspace: &Path,
        state: &Path,
        repository: &Path,
        binding: Binding,
        repo_id: String,
        selection: Selection,
        allow_init: bool,
    ) -> Result<Self> {
        family.verify_layout_scope(workspace,state,repository)?;
        explicit_selection(&selection)?;
        disjoint_paths(&[workspace, state, repository])?;
        let workspace_lease = RootLease::open(workspace)?;
        let state_lease = RootLease::open(state)?;
        no_legacy_workspace(workspace)?;
        Ok(Self {
            family,
            workspace: workspace.to_owned(),
            state: state.to_owned(),
            repository: repository.to_owned(),
            workspace_id: security::identity(workspace, true)?,
            state_id: security::identity(state, true)?,
            binding,
            repo_id,
            selection,
            allow_init,
            workspace_lease,
            state_lease,
        })
    }
    fn current(&self) -> Result<()> {
        self.family.verify_layout_scope(&self.workspace,&self.state,&self.repository)?;
        self.workspace_lease.verify()?;
        self.state_lease.verify()?;
        no_legacy_workspace(&self.workspace)?;
        ensure!(
            security::identity(&self.workspace, true)? == self.workspace_id
                && security::identity(&self.state, true)? == self.state_id,
            "V3 CLI authority physical scope changed"
        );
        Ok(())
    }
}
impl Authority for ExplicitV3Authority {
    fn root(&self, b: &Binding, id: &str, path: &Path) -> bool {
        b == &self.binding
            && id == self.repo_id
            && path == self.repository
            && self.current().is_ok()
            && (if self.allow_init
                && matches!(fs::symlink_metadata(path),Err(e)if e.kind()==std::io::ErrorKind::NotFound)
            {
                security::local_ntfs(path).is_ok()
            } else {
                security::private_dir(path).is_ok()
            })
    }
    fn local_atomic(&self, path: &Path) -> bool {
        path == self.repository && security::local_ntfs(path).is_ok()
    }
    fn create_repository_root(&self, path: &Path) -> Result<()> {
        ensure!(
            self.allow_init && path == self.repository,
            "V3 CLI repository creation denied"
        );
        self.current()?;
        absent(path)?;
        security::create_private(path)
    }
    fn object(&self, b: &Binding, id: &str, path: &str) -> bool {
        b == &self.binding
            && opaque(id)
            && valid_path(path)
            && !path.contains('/')
            && path.is_ascii()
            && !reserved_v3_path(path)
            && self.current().is_ok()
            && ManagedScopeGate::checked(Some(self.selection.clone()))
                .and_then(|g| g.file(path, false))
                .unwrap_or(false)
    }
    fn catalog(&self, b: &Binding) -> bool {
        b == &self.binding && self.current().is_ok()
    }
}
fn read_authenticated_bootstrap(state: &Path, master: &str) -> Result<ProfileV3> {
    let lease = RootLease::open(state)?;
    let (public_file, bytes) = HeldBlob::reopen(state.join(STATE_MARKER), &lease)?;
    let public: PublicV3 = serde_json::from_slice(&bytes)?;
    ensure!(
        public.version == 3
            && opaque(&public.repo_id)
            && public.parameters.scheme == 1
            && public.parameters.key_version == 1
            && public.parameters.salt != [0; 32],
        "V3 public profile shape"
    );
    let key = CatalogKey::new(master, &public.parameters, &public.binding, &public.repo_id)?;
    let (_sealed, wire) = HeldBlob::reopen(state.join(STATE_PROFILE), &lease)?;
    let profile: ProfileV3 = key.open(PROFILE_DOMAIN, &public.repo_id, &wire)?;
    ensure!(
        profile.version == 3
            && profile.public == public
            && profile.public_file_id == public_file.id
            && profile.state == state
            && profile.state_id == security::identity(state, true)?
            && profile.selection_revision == 1
            && profile.policy_revision == 1
            && raw_part_supported(profile.raw_part_bytes),
        "V3 authenticated bootstrap differs"
    );
    explicit_selection(&profile.selection)?;
    disjoint_paths(&[&profile.workspace, &profile.state, &profile.repository])?;
    lease.verify()?;
    Ok(profile)
}
fn cli_master() -> Result<zeroize::Zeroizing<String>> {
    let secret = zeroize::Zeroizing::new(
        std::env::var("CLOUDSYNC_MANAGED_MASTER")
            .map_err(|_| anyhow::anyhow!("managed V3 shared master required"))?,
    );
    std::env::remove_var("CLOUDSYNC_MANAGED_MASTER");
    ensure!(
        !secret.is_empty() && secret.len() <= 1024,
        "invalid shared master"
    );
    Ok(secret)
}
pub(crate) fn cli_init(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    selected: Vec<String>,
    execute: bool,
) -> Result<serde_json::Value> {
    cli_init_with_part(state,workspace,repository,selected,execute,PART)
}
pub(crate) fn cli_init_with_part(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    selected: Vec<String>,
    execute: bool,
    part: u64,
) -> Result<serde_json::Value> {
    anyhow::bail!("registered CloudSync family route required")
}
pub(crate) fn cli_init_registered(
    preflight: crate::managed_local_profile::ManagedFamilyPreflight,
    selected: Vec<String>,
    execute: bool,
    part: u64,
) -> Result<serde_json::Value> {
    ensure!(execute && raw_part_supported(part), "V3 explicit initialization execute and supported Raw profile required");
    let selection = Selection::Only(selected)
        .checked()
        .map_err(|_| anyhow::anyhow!("invalid explicit V3 selection"))?;
    explicit_selection(&selection)?;
    preflight.require_selected_creation()?;
    let workspace = preflight.root().to_path_buf();
    let repository = preflight.repository().to_path_buf();
    no_legacy_workspace(&workspace)?;
    let repo_id = fresh_id()?;
    let binding = Binding::new("managed-local-v3", &repo_id, &repo_id)
        .map_err(|_| anyhow::anyhow!("V3 binding"))?;
    let master=cli_master()?;
    let params=PublicParameters::generate(1)?;
    let key=CatalogKey::new(&master,&params,&binding,&repo_id)?;
    let family=std::sync::Arc::new(preflight.open()?);
    let state=family.create_layout()?;
    let authority = ExplicitV3Authority::new(
        family,
        &workspace,
        &state,
        &repository,
        binding.clone(),
        repo_id.clone(),
        selection.clone(),
        true,
    )?;
    let session = FirstV3Session::initialize_with_part_prepared(
        &workspace,
        &state,
        &repository,
        binding,
        &repo_id,
        &master,
        params, key,
        selection,
        &authority,
        SplitCatalogOptInV3::FreshInternalRepository,
        true,
        part,
    )?;
    let current = session.observe()?;
    Ok(
        serde_json::json!({"mode":"managed_split_v3","status":"fresh_initialized","repository_id":current.repo_id,"generation":0,"selection_revision":current.selection_revision,"policy_revision":current.policy_revision,"part_bytes":session.profile.raw_part_bytes,"baseline_observed":false,"automatic_sync":false}),
    )
}
pub(crate) fn cli_sync_first(state: &Path, path: &str, execute: bool) -> Result<serde_json::Value> {
    anyhow::bail!("registered CloudSync family route required")
}
pub(crate) fn cli_sync_registered(family: crate::managed_local_profile::ManagedFamilyLease, path: &str, execute: bool) -> Result<serde_json::Value> {
    ensure!(execute, "V3 explicit first selected sync execute required");
    ensure!(
        valid_path(path) && !path.contains('/') && path.is_ascii() && !reserved_v3_path(path),
        "V3 root-level ASCII path required"
    );
    let state = family.existing_layout()?;
    let family=std::sync::Arc::new(family);
    let master = cli_master()?;
    let p = read_authenticated_bootstrap(&state, &master)?;
    family.verify_layout_scope(&p.workspace,&p.state,&p.repository)?;
    // No source open for a path excluded by actual authenticated profile.
    ensure!(
        ManagedScopeGate::checked(Some(p.selection.clone()))?.file(path, false)?,
        "V3 selected source outside authenticated profile"
    );
    let authority = ExplicitV3Authority::new(
        family,
        &p.workspace,
        &p.state,
        &p.repository,
        p.public.binding.clone(),
        p.public.repo_id.clone(),
        p.selection.clone(),
        false,
    )?;
    ensure!(
        authority.workspace_id == p.workspace_id && authority.state_id == p.state_id,
        "V3 bootstrap physical scope mismatch"
    );
    let session = FirstV3Session::open(
        &state,
        &master,
        &authority,
        SplitCatalogOptInV3::FreshInternalRepository,
    )?;
    ensure!(
        session.profile == p,
        "V3 authenticated bootstrap changed before session admission"
    );
    // Existing selected scope is already authorized; bind exact currently
    // displayed ordinary leaf spelling rather than inventing a name alias.
    let source = p.workspace.join(path);
    security::ordinary(&source, false)?;
    ensure!(
        source.canonicalize()?.file_name() == Some(std::ffi::OsStr::new(path)),
        "V3 exact source leaf changed"
    );
    let result = match session.sync_first(path, true) {
        Ok(result) => result,
        Err(error) => {
            // No retry or clearing when a retained pending/stage/head may exist.
            // Exact current state observation is separate from commit authority.
            let retained = (|| -> Result<bool> {
                session.state_lease.verify()?;
                session.sync_lease.verify()?;
                session.stage_lease.verify()?;
                session.baseline_lease.verify()?;
                let mut pending = false;
                for entry in fs::read_dir(session.profile.state.join("v3-sync-state"))? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let name = name.to_str().context("unknown V3 sync-state name")?;
                    if name != "v3-sync.lock" {
                        pending = true;
                    } else {
                        security::ordinary(&entry.path(), false)?;
                    }
                }
                Ok(pending
                    || fs::read_dir(session.profile.state.join("v3-baselines"))?
                        .next()
                        .is_some()
                    || fs::read_dir(session.profile.state.join("stage"))?
                        .next()
                        .is_some()
                    || session.repository.base.catalog_latest(&session.key)? != 0
                    || fs::read_dir(session.repository.base.root.join("proposals"))?
                        .next()
                        .is_some())
            })();
            if retained.unwrap_or(true) {
                return Ok(
                    serde_json::json!({"mode":"managed_split_v3","status":"held_retained_state","state_requires_inspection":true,"automatic_sync":false,"do_not_replay":true,"detail":error.to_string()}),
                );
            }
            return Err(error);
        }
    };
    Ok(match result {
        FirstSessionOutcomeV3::CommittedBaselineObserved {
            logical_id,
            proposal,
            generation,
            baseline_digest,
            verified_layout,
        } => {
            serde_json::json!({"mode":"managed_split_v3","status":"committed_baseline_observed","logical_id":logical_id,"proposal":proposal,"generation":generation,"baseline_digest":baseline_digest,"catalog_attached":true,"automatic_sync":false,
                "verified_layout":verified_layout,"explorer_badge_published":false})
        }
        FirstSessionOutcomeV3::HeldAfterAttempt => {
            serde_json::json!({"mode":"managed_split_v3","status":"held_after_attempt","catalog_attachment_uncertain":true,"automatic_sync":false,"pending_retained":true,"do_not_replay":true})
        }
    })
}
