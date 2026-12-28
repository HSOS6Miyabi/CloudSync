//! First selected-source V3 fence and typed durable pending scope. No active
//! profile/storage caller or baseline mutation; future observer must be the
//! authenticated V3 profile/selection store, not a UI draft or legacy IndexDb.
use super::*;
use crate::{
    allow_roots::Selection,
    large_file_chunk::WireHashes,
    large_file_chunk_manifest_v2::{WireRecipeV2, WireRoleV2},
    large_file_chunk_prepare_v2::{prepare_verified_chunks, PreparedChunkV2},
    logical_object::{Layout, PlainNaming, StreamMode},
    managed_scope_gate::ManagedScopeGate,
    streaming_object::{self, StreamingObjectStore},
};
use md5::{Digest, Md5};
#[path = "managed_split_catalog_v3_session.rs"]
pub(in super::super::super) mod session;
const PART: u64 = 4 * 1024 * 1024;
const PART_8_MIB: u64 = 8 * 1024 * 1024;

/// Selected profile's sealed numeric extent. Existing fixed4MiB stays default;
/// explicit fixed8MiB uses the same wire recipe and manifest/storage limits.
fn raw_part_supported(part: u64) -> bool {
    matches!(part, PART | PART_8_MIB)
}
fn raw_split_extent(part: u64, size: u64) -> bool {
    let limits = ManifestLimitsV2::current();
    raw_part_supported(part)
        && size > part
        && size <= limits.max_logical
        && size <= limits.max_wire_object
        && part <= limits.max_part
        && size.div_ceil(part) < limits.max_members as u64
}
#[cfg(test)]
#[test]
fn v3_explicit_raw_extent_profiles_keep_manifest_member_and_wire_bounds() {
    assert!(raw_split_extent(PART, 508 * 1024 * 1024));
    assert!(!raw_split_extent(PART, 508 * 1024 * 1024 + 1));
    assert!(raw_split_extent(PART_8_MIB, 508 * 1024 * 1024 + 1));
    assert!(raw_split_extent(PART_8_MIB, 1016 * 1024 * 1024));
    assert!(!raw_split_extent(PART_8_MIB, 1016 * 1024 * 1024 + 1));
    assert!(!raw_split_extent(PART_8_MIB, PART_8_MIB));
    assert!(!raw_split_extent(0, u64::MAX));
    assert!(!raw_split_extent(16 * 1024 * 1024, 1024 * 1024 * 1024));
    assert!(!raw_split_extent(PART_8_MIB, u64::MAX));
}
const PENDING_DOMAIN: &str = "catalog-v3-selected-pending";

/// Descriptive observation of a verified committed first Data layout and live
/// selected source. Not a registration/queue/native publication authority.
/// Reacquire actual selection, catalog and physical identities before use;
/// this snapshot is not a durable baseline or a recoverable grant.
#[derive(Debug, PartialEq, Eq)]
pub(in super::super::super) struct SelectedCommittedDataLayoutV3 {
    pub(in super::super::super) layout: VerifiedDataLayoutV3,
    pub(in super::super::super) observation: SelectionObservationV3,
    pub(in super::super::super) workspace_id: String,
    pub(in super::super::super) source_id: String,
    pub(in super::super::super) pending_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in super::super::super) struct SelectionObservationV3 {
    pub(in super::super::super) binding: Binding,
    pub(in super::super::super) repo_id: String,
    pub(in super::super::super) profile_scope: String,
    pub(in super::super::super) selection_revision: u64,
    pub(in super::super::super) selection: Selection,
    pub(in super::super::super) policy_revision: u64,
    pub(in super::super::super) excluded: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PendingV3 {
    version: u32,
    context: ManifestContextV2,
    observation: SelectionObservationV3,
    workspace_id: String,
    state_id: String,
    lock_id: String,
    source_id: String,
    logical_size: u64,
    logical_digest: String,
    md5: String,
    part_bytes: u64,
}
fn scope_exact(observed: &SelectionObservationV3, context: &ManifestContextV2) -> Result<()> {
    ensure!(
        observed.binding == context.binding
            && observed.repo_id == context.repo_id
            && opaque(&observed.profile_scope)
            && observed.selection_revision > 0
            && observed.policy_revision > 0
            && !observed.excluded,
        "V3 current selected scope identity invalid"
    );
    ensure!(
        context.expected_catalog_generation == 0
            && context.object_generation == 1
            && opaque(&context.logical_id)
            && opaque(&context.proposal_id)
            && valid_path(&context.logical_path)
            && !context.logical_path.contains('/')
            && context.logical_path.is_ascii(),
        "V3 first selected source requires fresh root-level ASCII file"
    );
    let canonical = observed
        .selection
        .clone()
        .checked()
        .map_err(|_| anyhow::anyhow!("V3 invalid selection"))?;
    ensure!(
        canonical == observed.selection,
        "V3 selection not canonical"
    );
    let gate = ManagedScopeGate::checked(Some(canonical))?;
    ensure!(
        gate.only_roots().is_some() && gate.file(&context.logical_path, observed.excluded)?,
        "V3 source outside explicit current selection"
    );
    Ok(())
}
/// Explicit held source, actual private workspace/state/lock and durable pending
/// record. This first narrow route does not reuse old SQL or reset baselines.
pub(in super::super::super) struct SelectedSourceV3<F> {
    workspace: PathBuf,
    state: PathBuf,
    workspace_lease: RootLease,
    state_lease: RootLease,
    lock: File,
    source: File,
    source_path: PathBuf,
    pending: PendingV3,
    pending_file: HeldBlob,
    observe: F,
    retired: std::cell::Cell<bool>,
}
impl<F: Fn() -> Result<SelectionObservationV3>> SelectedSourceV3<F> {
    pub(in super::super::super) fn begin(
        workspace: &Path,
        state: &Path,
        ctx: &ManifestContextV2,
        key: &CatalogKey,
        observe: F,
    ) -> Result<Self> {
        Self::begin_with_part(workspace, state, ctx, key, PART, observe)
    }
    fn begin_with_part(
        workspace: &Path,
        state: &Path,
        ctx: &ManifestContextV2,
        key: &CatalogKey,
        part: u64,
        observe: F,
    ) -> Result<Self> {
        ensure!(raw_part_supported(part), "unsupported V3 Raw part profile");
        ensure!(
            !workspace.starts_with(state)
                && !state.starts_with(workspace)
                && ctx.binding == key.binding
                && ctx.repo_id == key.repo_id,
            "V3 source/state overlap or repository mismatch"
        );
        let observation = observe()?;
        scope_exact(&observation, ctx)?;
        let workspace_lease = RootLease::open(workspace)?;
        let state_lease = RootLease::open(state)?;
        // Separate V3 state root. No legacy sync.lock or IndexDb opened.
        let lock_path = state.join("v3-sync.lock");
        let lock = security::exclusive_lock(&lock_path)?;
        security::private_file_locked(&lock)?;
        security::locked_path_matches(&lock, &lock_path)?;
        let lock_id = security::locked_id(&lock)?;
        exact_names(state, &["v3-sync.lock"])?;
        let pending_path = state.join(format!("v3-pending-{}", ctx.proposal_id));
        absent(&pending_path)?;
        let source_path = workspace.join(&ctx.logical_path);
        security::ordinary(&source_path, false)?;
        let mut source = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000)
            .open(&source_path)?;
        security::private_file_locked(&source)?;
        security::locked_path_matches(&source, &source_path)?;
        let source_id = security::locked_id(&source)?;
        let size = source.metadata()?.len();
        ensure!(
            raw_split_extent(part, size),
            "V3 first typed Raw split extent"
        );
        let (logical_digest, md5) = source_digest(&mut source, size)?;
        let pending = PendingV3 {
            version: 3,
            context: ctx.clone(),
            observation: observation.clone(),
            workspace_id: security::identity(workspace, true)?,
            state_id: security::identity(state, true)?,
            lock_id,
            source_id,
            logical_size: size,
            logical_digest,
            md5,
            part_bytes: part,
        };
        workspace_lease.verify()?;
        state_lease.verify()?;
        ensure!(
            observe()? == observation,
            "V3 selection changed before pending creation"
        );
        let pending_wire = key.seal(PENDING_DOMAIN, &ctx.proposal_id, &pending)?;
        let pending_file = HeldBlob::create(pending_path, &state_lease, &pending_wire)?;
        let this = Self {
            workspace: workspace.to_owned(),
            state: state.to_owned(),
            workspace_lease,
            state_lease,
            lock,
            source,
            source_path,
            pending,
            pending_file,
            observe,
            retired: std::cell::Cell::new(false),
        };
        this.verify()?;
        Ok(this)
    }
    fn verify(&self) -> Result<()> {
        ensure!(!self.retired.get(), "V3 selected source fence retired");
        let result = self.verify_inner();
        if result.is_err() {
            self.retired.set(true);
        }
        result
    }
    fn verify_inner(&self) -> Result<()> {
        self.workspace_lease.verify()?;
        self.state_lease.verify()?;
        ensure!(
            security::identity(&self.workspace, true)? == self.pending.workspace_id
                && security::identity(&self.state, true)? == self.pending.state_id,
            "V3 workspace/state binding changed"
        );
        security::private_file_locked(&self.lock)?;
        security::locked_path_matches(&self.lock, &self.state.join("v3-sync.lock"))?;
        security::private_file_locked(&self.source)?;
        security::locked_path_matches(&self.source, &self.source_path)?;
        ensure!(
            security::locked_id(&self.lock)? == self.pending.lock_id
                && security::locked_id(&self.source)? == self.pending.source_id
                && self.source.metadata()?.len() == self.pending.logical_size,
            "V3 held source or pass lock changed"
        );
        self.pending_file.identity(&self.state_lease)?;
        let now = (self.observe)()?;
        scope_exact(&now, &self.pending.context)?;
        ensure!(
            now == self.pending.observation,
            "V3 profile/selection/policy revision changed; retain pending"
        );
        Ok(())
    }
    fn exact_pending(&mut self, key: &CatalogKey) -> Result<()> {
        let result = self.exact_pending_inner(key);
        if result.is_err() {
            self.retired.set(true);
        }
        result
    }
    fn exact_pending_inner(&mut self, key: &CatalogKey) -> Result<()> {
        self.verify()?;
        let wire = self.pending_file.read(&self.state_lease)?;
        ensure!(
            key.open::<PendingV3>(PENDING_DOMAIN, &self.pending.context.proposal_id, &wire)?
                == self.pending,
            "V3 durable pending scope differs"
        );
        let (hash, md5) = source_digest(&mut self.source, self.pending.logical_size)?;
        ensure!(
            hash == self.pending.logical_digest && md5 == self.pending.md5,
            "V3 held source bytes changed"
        );
        self.verify()
    }
    /// Real streaming Raw preparation from the held exact source. The returned
    /// private prepared components remain grant-bound to this pending scope.
    pub(in super::super::super) fn prepare<'s>(
        &'s self,
        codec: &ChunkManifestCodecV2,
        source_stage: &Path,
        chunk_stage: &Path,
        limits: ManifestLimitsV2,
        quota: u64,
    ) -> Result<PreparedChunkV2<'s>> {
        self.verify()?;
        let mut source = self.source.try_clone()?;
        source.seek(SeekFrom::Start(0))?;
        let ctx = &self.pending.context;
        let p = streaming_object::prepare_stream(
            ctx.binding.clone(),
            &ctx.logical_path,
            source,
            wps365_sdk::transform::ExpectedLogical {
                len: self.pending.logical_size,
                blake3: *blake3::Hash::from_hex(&self.pending.logical_digest)?.as_bytes(),
            },
            StreamMode::Raw,
            PlainNaming::RcloneNoSuffix,
            false,
            None,
            None,
            self.pending.observation.policy_revision,
            streaming_object::Limits {
                max_logical: limits.max_logical,
                max_stored: limits.max_wire_object,
                max_metadata: 256 * 1024,
            },
            source_stage,
        )?;
        self.verify()?;
        prepare_verified_chunks(
            self,
            &p,
            codec,
            ctx,
            1,
            WireRecipeV2::RcloneSimpleJson {
                part_bytes: self.pending.part_bytes,
                pattern: "*.rclone_chunk.###".into(),
                start_from: 1,
                txn: Some(ctx.proposal_id[..8].to_owned()),
                small_wrapper: false,
                hashes: WireHashes {
                    md5: Some(self.pending.md5.clone()),
                    sha1: None,
                    sha256: None,
                },
            },
            None,
            limits,
            source_stage,
            chunk_stage,
            quota,
        )
    }
}
fn source_digest(file: &mut File, size: u64) -> Result<(String, String)> {
    file.seek(SeekFrom::Start(0))?;
    let mut b = [0u8; 64 * 1024];
    let mut n = 0u64;
    let mut hash = blake3::Hasher::new();
    let mut md5 = Md5::new();
    loop {
        let count = file.read(&mut b)?;
        if count == 0 {
            break;
        }
        n = n
            .checked_add(count as u64)
            .context("V3 source extent overflow")?;
        ensure!(n <= size, "V3 source extent changed");
        hash.update(&b[..count]);
        md5.update(&b[..count]);
    }
    ensure!(n == size, "V3 source short");
    file.seek(SeekFrom::Start(0))?;
    Ok((
        hash.finalize().to_hex().to_string(),
        format!("{:x}", md5.finalize()),
    ))
}
impl<F: Fn() -> Result<SelectionObservationV3>> StreamingObjectStore for SelectedSourceV3<F> {
    fn permits(&self, b: &Binding, path: &str) -> bool {
        b == &self.pending.context.binding
            && path == self.pending.context.logical_path
            && self.verify().is_ok()
    }
    fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
        anyhow::bail!("selected source cannot write objects")
    }
    fn read_immutable(&self, _: &ObjectRef, _: &mut dyn Write) -> Result<u64> {
        anyhow::bail!("selected source cannot read provider objects")
    }
    fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
        anyhow::bail!("selected source cannot read generations")
    }
    fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
        anyhow::bail!("selected source cannot publish generations")
    }
}
impl<A: Authority> FirstLocalV3<'_, A> {
    /// No baseline/outbox clearing here: return the actual scoped attachment
    /// outcome only; pending remains retained even on success for future ack.
    pub(in super::super::super) fn attach_selected_first<
        F: Fn() -> Result<SelectionObservationV3>,
    >(
        &self,
        source: &mut SelectedSourceV3<F>,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        limits: ManifestLimitsV2,
        decode_stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        source.exact_pending(key)?;
        ensure!(
            source.pending.context == candidate.context
                && source.pending.logical_size == candidate.logical_size
                && source.pending.logical_digest == candidate.logical_digest
                && candidate.storage_id
                    == store_id(
                        &candidate.context.logical_id,
                        &candidate.context.proposal_id
                    ),
            "V3 candidate differs from frozen selected source"
        );
        ensure!(
            !self.base.root.starts_with(&source.workspace)
                && !source.workspace.starts_with(&self.base.root)
                && !self.base.root.starts_with(&source.state)
                && !source.state.starts_with(&self.base.root),
            "V3 source/repository/state overlap"
        );
        self.guard(key)?;
        let object = self.base.logical_access(
            &candidate.context.logical_id,
            &candidate.storage_id,
            &candidate.context.logical_path,
            &candidate.context.logical_path,
            false,
            limits.max_wire_object.max(SEALED_V2_MAX as u64),
            false,
        )?;
        ensure!(
            (1..=SEALED_V2_MAX as u64).contains(&candidate.sealed_reference.size)
                && candidate.sealed_reference.id == candidate.sealed_reference.wire_name,
            "V3 exact bounded sealed candidate reference"
        );
        let mut sealed = Vec::new();
        let n = object.read_immutable(&candidate.sealed_reference, &mut sealed)?;
        ensure!(
            n == candidate.sealed_reference.size
                && digest(&sealed) == candidate.sealed_reference.id,
            "V3 selected sealed ref mismatch"
        );
        let manifest = codec.open(&sealed, &candidate.context, limits)?;
        ensure!(
            !manifest.base.content_crypt
                && manifest.base.key_version.is_none()
                && manifest.base.layout == Layout::CompatibleSingle
                && manifest.base.naming == PlainNaming::RcloneNoSuffix
                && manifest.base.policy_revision == source.pending.observation.policy_revision
                && manifest.groups.len() == 1,
            "V3 selected actual Raw recipe differs"
        );
        let group = &manifest.groups[0];
        ensure!(
            group.role == WireRoleV2::Data
                && matches!(&group.recipe, WireRecipeV2::RcloneSimpleJson{part_bytes, pattern, start_from:1, txn:Some(txn), small_wrapper:false, hashes} if *part_bytes == source.pending.part_bytes && raw_split_extent(*part_bytes, source.pending.logical_size) && pattern == "*.rclone_chunk.###" && txn == &candidate.context.proposal_id[..8] && hashes.md5.as_ref() == Some(&source.pending.md5) && hashes.sha1.is_none() && hashes.sha256.is_none()),
            "V3 selected actual fixed Raw recipe differs"
        );
        drop(object);
        source.exact_pending(key)?;
        let pending_digest = source.pending_file.digest.clone();
        let outcome = self.attach_first_inner(
            candidate,
            key,
            codec,
            None,
            limits,
            decode_stage,
            quota,
            0,
            Some(&pending_digest),
            || source.verify(),
        )?;
        if source.exact_pending(key).is_err() {
            return Ok(FirstAttachV3::UncertainAfterAttempt);
        }
        Ok(outcome)
    }
    /// In-process selected recovery under the same current source/pass lock.
    /// A physical committed head is not a selected baseline acknowledgement:
    /// bind it to the exact retained pending digest and requalify the live fence.
    /// Read-only actual current first commit, never candidate-only. The exact
    /// source remains held through complete logical read and final fences.
    pub(in super::super::super) fn observe_selected_committed_data_layout<
        F: Fn() -> Result<SelectionObservationV3>,
    >(
        &self, source: &mut SelectedSourceV3<F>, key: &CatalogKey,
        codec: &ChunkManifestCodecV2, limits: ManifestLimitsV2, decode_stage: &Path, quota: u64,
    ) -> Result<SelectedCommittedDataLayoutV3> {
        source.exact_pending(key)?;
        self.guard(key)?;
        let (_,layout)=self.with_committed_first_layout_bound(
            &source.pending.context.proposal_id,key,codec,None,limits,decode_stage,quota,
            Some((&source.pending.context.logical_id,&source.pending_file.digest)),
            |reader| { std::io::copy(reader,&mut std::io::sink())?; Ok(()) },
        )?;
        source.exact_pending(key)?;
        self.guard(key)?;
        ensure!(layout.context==source.pending.context && layout.catalog_generation==1
            && layout.logical_size==source.pending.logical_size
            && layout.logical_digest==source.pending.logical_digest
            && layout.data_wire.size==source.pending.logical_size
            && layout.data_wire.id==source.pending.logical_digest
            && layout.data_parts>=2, "V3 committed Data layout differs from current selected raw source");
        Ok(SelectedCommittedDataLayoutV3 {
            layout,
            observation:source.pending.observation.clone(),
            workspace_id:source.pending.workspace_id.clone(),
            source_id:source.pending.source_id.clone(),
            pending_digest:source.pending_file.digest.clone(),
        })
    }

    pub(in super::super::super) fn reconcile_selected_first<
        F: Fn() -> Result<SelectionObservationV3>,
    >(
        &self,
        source: &mut SelectedSourceV3<F>,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        limits: ManifestLimitsV2,
        decode_stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        let result = (|| -> Result<FirstAttachV3> {
            source.exact_pending(key)?;
            self.guard(key)?;
            let proposal = &source.pending.context.proposal_id;
            let outcome = self.reconcile_first_bound(
                proposal,
                key,
                codec,
                None,
                limits,
                decode_stage,
                quota,
                Some((
                    &source.pending.context.logical_id,
                    &source.pending_file.digest,
                )),
            )?;
            source.exact_pending(key)?;
            Ok(outcome)
        })();
        Ok(result.unwrap_or(FirstAttachV3::UncertainAfterAttempt))
    }
}
