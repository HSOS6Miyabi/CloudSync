//! Narrow first actual internal V3 repository attachment. Private capability,
//! new marker3 roots only, no caller in ordinary sync/CLI, no migration/replay.
use super::*;
use cloudsync_formats::large_file_chunk_local::RootLease;
use cloudsync_base::managed_local_security as security;
use std::os::windows::fs::OpenOptionsExt;
#[path = "managed_split_catalog_v3_selection.rs"]
pub(in super::super) mod selection;
const INTENT_DOMAIN: &str = "catalog-v3-first-attach-intent";
const ATTEMPT_DOMAIN: &str = "catalog-v3-first-attach-attempt";
const META_CAP: usize = CATALOG_MAX + 65536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) enum FirstAttachV3 {
    Committed { proposal: String, generation: u64 },
    NoConfirmedAttempt,
    UncertainAfterAttempt,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct IntentV3 {
    version: u32,
    binding: Binding,
    repo_id: String,
    logical_id: String,
    proposal: String,
    expected: u64,
    next: u64,
    root_id: String,
    marker_id: String,
    catalog_dir_id: String,
    journal_dir_id: String,
    generation_file_id: String,
    seal_digest: String,
    seal_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_pending_digest: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AttemptV3 {
    version: u32,
    proposal: String,
    intent_digest: String,
    intent_file_id: String,
}
struct HeldBlob {
    file: File,
    path: PathBuf,
    id: String,
    bytes: u64,
    digest: String,
}
fn digest(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}
fn absent(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!("V3 destination occupied; retain without replacement"),
    }
}
fn exact_names(dir: &Path, names: &[&str]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("V3 nonunicode census")?;
        ensure!(
            names.contains(&name) && seen.insert(name.to_owned()),
            "V3 unexpected owned census entry"
        );
    }
    ensure!(seen.len() == names.len(), "V3 owned census differs");
    Ok(())
}
impl HeldBlob {
    fn identity(&self, lease: &RootLease) -> Result<()> {
        lease.verify()?;
        security::private_file_locked(&self.file)?;
        security::locked_path_matches(&self.file, &self.path)?;
        ensure!(
            security::locked_id(&self.file)? == self.id
                && self.file.metadata()?.len() == self.bytes,
            "V3 held metadata identity/extent changed"
        );
        Ok(())
    }
    fn create(path: PathBuf, lease: &RootLease, data: &[u8]) -> Result<Self> {
        ensure!(
            !data.is_empty() && data.len() <= META_CAP,
            "V3 proposed metadata size"
        );
        lease.verify()?;
        absent(&path)?;
        let mut file = security::open_move_locked(&path, true)?;
        let id = security::locked_id(&file)?;
        security::private_file_locked(&file)?;
        file.write_all(data)?;
        file.sync_all()?;
        let mut held = Self {
            file,
            path,
            id,
            bytes: data.len() as u64,
            digest: digest(data),
        };
        ensure!(held.read(lease)? == data, "V3 same held write readback");
        Ok(held)
    }
    fn reopen(path: PathBuf, lease: &RootLease) -> Result<(Self, Vec<u8>)> {
        lease.verify()?;
        let mut file = security::private_archive_locked(&path)?;
        let bytes = file.metadata()?.len();
        ensure!(
            (1..=META_CAP as u64).contains(&bytes),
            "V3 retained metadata extent"
        );
        let id = security::locked_id(&file)?;
        let mut data = vec![0; bytes as usize];
        file.read_exact(&mut data)?;
        ensure!(
            file.read(&mut [0u8; 1])? == 0,
            "V3 retained metadata trailing byte"
        );
        let held = Self {
            file,
            path,
            id,
            bytes,
            digest: digest(&data),
        };
        held.identity(lease)?;
        Ok((held, data))
    }
    fn read(&mut self, lease: &RootLease) -> Result<Vec<u8>> {
        self.identity(lease)?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut data = vec![0; self.bytes as usize];
        self.file.read_exact(&mut data)?;
        ensure!(
            self.file.read(&mut [0u8; 1])? == 0 && digest(&data) == self.digest,
            "V3 held metadata bytes changed"
        );
        self.identity(lease)?;
        Ok(data)
    }
}
/// No existing public repository handle can open marker3. The inherited base
/// is deliberately private and never returned; old V1/V2 APIs remain unchanged.
pub(in super::super) struct FirstLocalV3<'a, A: Authority> {
    base: LocalManagedRepository<'a, A>,
    root: RootLease,
    marker: HeldBlob,
    catalog: RootLease,
    journal: RootLease,
}
impl<'a, A: Authority> FirstLocalV3<'a, A> {
    pub(in super::super) fn initialize(
        path: &Path,
        binding: Binding,
        repo_id: &str,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
    ) -> Result<Self> {
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository && opaque(repo_id),
            "V3 explicit fresh repository required"
        );
        let parent = path.parent().context("V3 parent")?;
        security::ordinary(parent, true)?;
        ensure!(
            parent.is_absolute() && parent.canonicalize()? == parent,
            "V3 noncanonical parent"
        );
        let path = parent.join(path.file_name().context("V3 repository name")?);
        absent(&path)?;
        ensure!(
            authority.root(&binding, repo_id, &path)
                && authority.local_atomic(&path)
                && authority.catalog(&binding),
            "V3 repository creation denied"
        );
        authority.create_repository_root(&path)?;
        let root = RootLease::open(&path)?;
        ensure!(
            fs::read_dir(&path)?.next().is_none(),
            "new V3 repository nonempty"
        );
        for child in CHILDREN {
            root.verify()?;
            security::create_private(&path.join(child))?;
        }
        let marker = Marker {
            format: 3,
            binding: binding.clone(),
            repo_id: repo_id.to_owned(),
        };
        let _marker = HeldBlob::create(
            path.join("repository.json"),
            &root,
            &serde_json::to_vec(&marker)?,
        )?;
        drop(_marker);
        Self::open(&path, binding, repo_id, authority, opt)
    }
    pub(in super::super) fn open(
        path: &Path,
        binding: Binding,
        repo_id: &str,
        authority: &'a A,
        opt: SplitCatalogOptInV3,
    ) -> Result<Self> {
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository && opaque(repo_id),
            "V3 explicit repository permit required"
        );
        security::ordinary(path, true)?;
        ensure!(
            path.is_absolute() && path.canonicalize()? == path,
            "V3 noncanonical root"
        );
        let path = path.to_owned();
        let root = RootLease::open(&path)?;
        ensure!(
            authority.root(&binding, repo_id, &path)
                && authority.local_atomic(&path)
                && authority.catalog(&binding),
            "V3 repository access denied"
        );
        let marker_path = path.join("repository.json");
        let mut marker_file = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000)
            .open(&marker_path)?;
        security::private_file_locked(&marker_file)?;
        security::locked_path_matches(&marker_file, &marker_path)?;
        let marker_size = marker_file.metadata()?.len();
        ensure!((1..=8192).contains(&marker_size), "V3 marker extent");
        let mut marker_bytes = vec![0u8; marker_size as usize];
        marker_file.read_exact(&mut marker_bytes)?;
        ensure!(
            marker_file.read(&mut [0u8; 1])? == 0,
            "V3 marker trailing bytes"
        );
        let marker_held = HeldBlob {
            id: security::locked_id(&marker_file)?,
            file: marker_file,
            path: marker_path,
            bytes: marker_size,
            digest: digest(&marker_bytes),
        };
        marker_held.identity(&root)?;
        let marker: Marker = serde_json::from_slice(&marker_bytes)?;
        exact_names(
            &path,
            &[
                "repository.json",
                "logical",
                "packs",
                "pack-generations",
                "catalog-generations",
                "proposals",
            ],
        )?;
        ensure!(
            marker
                == (Marker {
                    format: 3,
                    binding,
                    repo_id: repo_id.to_owned()
                }),
            "V3 marker mismatch; no legacy adoption"
        );
        let mut dirs: [String; 5] = Default::default();
        for (i, child) in CHILDREN.iter().enumerate() {
            let p = path.join(child);
            security::private_dir(&p)?;
            dirs[i] = id(&p)?;
        }
        let base = LocalManagedRepository {
            identity: id(&path)?,
            root: path,
            marker,
            dirs,
            authority,
        };
        base.check()?;
        let catalog = RootLease::open(&base.catalog_dir())?;
        let journal = RootLease::open(&base.root.join("proposals"))?;
        Ok(Self {
            base,
            root,
            marker: marker_held,
            catalog,
            journal,
        })
    }
    fn guard(&self, key: &CatalogKey) -> Result<()> {
        self.base.catalog_guard(key)?;
        ensure!(self.base.marker.format == 3, "V3 marker changed");
        self.root.verify()?;
        self.marker.identity(&self.root)?;
        self.catalog.verify()?;
        self.journal.verify()
    }
    fn intent_path(&self, proposal: &str) -> PathBuf {
        self.base
            .root
            .join("proposals")
            .join(format!("{proposal}.v3-intent"))
    }
    fn attempt_path(&self, proposal: &str) -> PathBuf {
        self.base
            .root
            .join("proposals")
            .join(format!("{proposal}.v3-attempt"))
    }
    fn first_empty(&self, key: &CatalogKey) -> Result<()> {
        self.guard(key)?;
        ensure!(
            self.base.catalog_latest(key)? == 0
                && fs::read_dir(self.base.catalog_dir())?.next().is_none()
                && fs::read_dir(self.base.root.join("proposals"))?
                    .next()
                    .is_none(),
            "V3 nonempty generation or pending journal; no replay"
        );
        Ok(())
    }
    // The existing private admission writer checks the implicit empty generation
    // zero only, never a legacy persisted catalog on this marker3 capability.
    pub(in super::super) fn admit_first(
        &self,
        ctx: &ManifestContextV2,
        prepared: &mut cloudsync_formats::large_file_chunk_prepare_v2::PreparedChunkV2<'_>,
        codec: &ChunkManifestCodecV2,
        key: &CatalogKey,
        limits: ManifestLimitsV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        stage: &Path,
        candidate_quota: u64,
        decode_quota: u64,
    ) -> Result<LocalCandidateV2> {
        self.first_empty(key)?;
        let candidate = self.base.admit_prepared_local_v2(
            ctx,
            prepared,
            codec,
            key,
            limits,
            content_key,
            stage,
            candidate_quota,
            decode_quota,
        )?;
        self.first_empty(key)?;
        Ok(candidate)
    }
    pub(in super::super) fn attach_first(
        &self,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        self.attach_first_inner(
            candidate,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            0,
            None,
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(in super::super) fn fixture_lost_response_first(
        &self,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        self.attach_first_inner(
            candidate,
            key,
            codec,
            None,
            limits,
            stage,
            quota,
            1,
            None,
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(in super::super) fn fixture_stopped_attempt_first(
        &self,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        self.attach_first_inner(
            candidate,
            key,
            codec,
            None,
            limits,
            stage,
            quota,
            2,
            None,
            || Ok(()),
        )
    }
    fn attach_first_inner(
        &self,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        fixture_fault: u8,
        pending_digest: Option<&str>,
        source_fence: impl Fn() -> Result<()>,
    ) -> Result<FirstAttachV3> {
        source_fence()?;
        self.first_empty(key)?;
        let old = CatalogV3::fresh(SplitCatalogOptInV3::FreshInternalRepository, key)?.seal(key)?;
        let next = self.base.propose_fresh_split_catalog_v3(
            SplitCatalogOptInV3::FreshInternalRepository,
            &old,
            0,
            candidate,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
        )?;
        let sealed = next.seal(key)?;
        let proposal = &candidate.context.proposal_id;
        source_fence()?;
        self.first_empty(key)?;
        let mut generation = HeldBlob::create(
            self.base
                .catalog_dir()
                .join(format!(".staging-v3-{proposal}")),
            &self.catalog,
            &sealed,
        )?;
        let intent = IntentV3 {
            version: 3,
            binding: key.binding.clone(),
            repo_id: key.repo_id.clone(),
            logical_id: candidate.context.logical_id.clone(),
            proposal: proposal.clone(),
            expected: 0,
            next: 1,
            root_id: self.base.identity.clone(),
            marker_id: self.marker.id.clone(),
            catalog_dir_id: self.base.dirs[3].clone(),
            journal_dir_id: self.base.dirs[4].clone(),
            generation_file_id: generation.id.clone(),
            seal_digest: generation.digest.clone(),
            seal_bytes: generation.bytes,
            selected_pending_digest: pending_digest.map(str::to_owned),
        };
        let intent_wire = key.seal(INTENT_DOMAIN, proposal, &intent)?;
        let mut held_intent =
            HeldBlob::create(self.intent_path(proposal), &self.journal, &intent_wire)?;
        self.guard(key)?;
        ensure!(
            self.base.catalog_latest(key)? == 0
                && self
                    .base
                    .path_granted(&intent.logical_id, &candidate.context.logical_path),
            "V3 first CAS authority/head changed"
        );
        ensure!(
            key.open::<IntentV3>(INTENT_DOMAIN, proposal, &held_intent.read(&self.journal)?)?
                == intent,
            "V3 exact retained intent"
        );
        source_fence()?;
        let attempt = AttemptV3 {
            version: 3,
            proposal: proposal.clone(),
            intent_digest: held_intent.digest.clone(),
            intent_file_id: held_intent.id.clone(),
        };
        let mut held_attempt = HeldBlob::create(
            self.attempt_path(proposal),
            &self.journal,
            &key.seal(ATTEMPT_DOMAIN, proposal, &attempt)?,
        )?;
        // Any error after durable attempt is uncertainty. Never try this rename
        // again (even if destination apparently absent), never undo/delete.
        let after = (|| -> Result<()> {
            source_fence()?;
            self.guard(key)?;
            ensure!(
                self.base.catalog_latest(key)? == 0
                    && self
                        .base
                        .path_granted(&intent.logical_id, &candidate.context.logical_path),
                "V3 CAS current scope changed"
            );
            ensure!(
                key.open::<AttemptV3>(
                    ATTEMPT_DOMAIN,
                    proposal,
                    &held_attempt.read(&self.journal)?
                )? == attempt,
                "V3 exact attempt"
            );
            held_intent.identity(&self.journal)?;
            let stage_name = format!(".staging-v3-{proposal}");
            let intent_name = format!("{proposal}.v3-intent");
            let attempt_name = format!("{proposal}.v3-attempt");
            exact_names(&self.base.catalog_dir(), &[&stage_name])?;
            exact_names(
                &self.base.root.join("proposals"),
                &[&intent_name, &attempt_name],
            )?;
            generation.identity(&self.catalog)?;
            let dest = gen(&self.base.catalog_dir(), 1);
            absent(&dest)?;
            ensure!(
                fixture_fault != 2,
                "synthetic observed stop after durable attempt before rename"
            );
            source_fence()?;
            security::rename_locked(&generation.file, &dest)?;
            generation.path = dest;
            ensure!(
                generation.read(&self.catalog)? == sealed,
                "V3 actual generation readback differs"
            );
            sync_parent(&self.base.catalog_dir())?;
            source_fence()?;
            ensure!(
                fixture_fault != 1,
                "synthetic lost response after generation publication"
            );
            Ok(())
        })();
        drop(generation);
        drop(held_attempt);
        drop(held_intent);
        if after.is_err() {
            return Ok(FirstAttachV3::UncertainAfterAttempt);
        }
        let outcome = self.reconcile_first_bound(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            pending_digest.map(|d| (candidate.context.logical_id.as_str(), d)),
        )?;
        if source_fence().is_err() {
            return Ok(FirstAttachV3::UncertainAfterAttempt);
        }
        match outcome {
            FirstAttachV3::NoConfirmedAttempt => Ok(FirstAttachV3::UncertainAfterAttempt),
            other => Ok(other),
        }
    }
    /// Repository-read-only reconciliation (private decode scratch may be created); no attempt/rename/delete. Existing
    /// stage/intent/attempt are retained on all failures, including absent head.
    pub(in super::super) fn reconcile_first(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
    ) -> Result<FirstAttachV3> {
        self.reconcile_first_bound(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            None,
        )
    }
    pub(in super::super) fn reconcile_first_bound(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        expected_selected: Option<(&str, &str)>,
    ) -> Result<FirstAttachV3> {
        if self.first_empty(key).is_ok() {
            return Ok(FirstAttachV3::NoConfirmedAttempt);
        }
        let result = self.with_committed_first_bound(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            expected_selected,
            |reader| {
                std::io::copy(reader, &mut std::io::sink())?;
                Ok(())
            },
        );
        Ok(if result.is_ok() {
            FirstAttachV3::Committed {
                proposal: proposal.to_owned(),
                generation: 1,
            }
        } else {
            FirstAttachV3::UncertainAfterAttempt
        })
    }
    pub(in super::super) fn with_committed_first<T>(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.with_committed_first_bound(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            None,
            consume,
        )
    }
    fn with_committed_first_bound<T>(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        expected_selected: Option<(&str, &str)>,
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.with_committed_first_layout_bound(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            expected_selected,
            consume,
        )
        .map(|(value, _)| value)
    }

    fn with_committed_first_layout_bound<T>(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        expected_selected: Option<(&str, &str)>,
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<(T, VerifiedDataLayoutV3)> {
        self.with_committed_first_layout_gate(
            proposal,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            expected_selected,
            None,
            |reader, _| consume(reader),
        )
    }
    fn with_committed_first_layout_gate<T>(
        &self,
        proposal: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        stage: &Path,
        quota: u64,
        expected_selected: Option<(&str, &str)>,
        expected_anchor: Option<(&ObjectRef, u64, &str)>,
        consume: impl FnOnce(&mut dyn Read, &dyn Fn() -> Result<()>) -> Result<T>,
    ) -> Result<(T, VerifiedDataLayoutV3)> {
        self.guard(key)?;
        ensure!(
            opaque(proposal) && self.base.catalog_latest(key)? == 1,
            "V3 exact first committed head absent"
        );
        let (intent_file, intent_wire) =
            HeldBlob::reopen(self.intent_path(proposal), &self.journal)?;
        let intent: IntentV3 = key.open(INTENT_DOMAIN, proposal, &intent_wire)?;
        if let Some((logical_id, pending_digest)) = expected_selected {
            ensure!(
                opaque(logical_id)
                    && opaque(pending_digest)
                    && intent.logical_id == logical_id
                    && intent.selected_pending_digest.as_deref() == Some(pending_digest),
                "V3 exact held intent is not this selected pending scope"
            );
        }
        let (attempt_file, attempt_wire) =
            HeldBlob::reopen(self.attempt_path(proposal), &self.journal)?;
        let attempt: AttemptV3 = key.open(ATTEMPT_DOMAIN, proposal, &attempt_wire)?;
        ensure!(
            intent.version == 3
                && intent.binding == key.binding
                && intent.repo_id == key.repo_id
                && intent.proposal == proposal
                && intent.expected == 0
                && intent.next == 1
                && intent.root_id == self.base.identity
                && intent.marker_id == self.marker.id
                && intent.catalog_dir_id == self.base.dirs[3]
                && intent.journal_dir_id == self.base.dirs[4]
                && opaque(&intent.logical_id)
                && intent.selected_pending_digest.as_deref().is_none_or(opaque)
                && attempt
                    == (AttemptV3 {
                        version: 3,
                        proposal: proposal.to_owned(),
                        intent_digest: intent_file.digest.clone(),
                        intent_file_id: intent_file.id.clone()
                    }),
            "V3 retained intent/attempt identity differs"
        );
        exact_names(
            &self.base.catalog_dir(),
            &["generation-00000000000000000001"],
        )?;
        let intent_name = format!("{proposal}.v3-intent");
        let attempt_name = format!("{proposal}.v3-attempt");
        exact_names(
            &self.base.root.join("proposals"),
            &[&intent_name, &attempt_name],
        )?;
        let (head, sealed) = HeldBlob::reopen(gen(&self.base.catalog_dir(), 1), &self.catalog)?;
        ensure!(
            head.id == intent.generation_file_id
                && head.digest == intent.seal_digest
                && head.bytes == intent.seal_bytes,
            "V3 first generation is foreign or changed"
        );
        let snapshot = CatalogV3::open(key, 1, &sealed)?;
        ensure!(
            snapshot.files.len() == 1,
            "V3 first head contains unexpected items"
        );
        let row = snapshot.split_row(&intent.logical_id)?;
        if let Some((reference, size, digest)) = expected_anchor {
            ensure!(
                matches!(&row.anchor, AnchorV3::SplitV2{sealed_reference,logical_size,logical_digest,..} if sealed_reference==reference&&*logical_size==size&&logical_digest==digest),
                "V3 held committed anchor differs from exact retained baseline"
            );
        }
        ensure!(
            matches!(&row.anchor, AnchorV3::SplitV2 { context, .. } if context.proposal_id == proposal),
            "V3 exact proposal anchor differs"
        );
        let current = || -> Result<()> {
            self.guard(key)?;
            ensure!(self.base.catalog_latest(key)? == 1, "V3 first head changed");
            exact_names(
                &self.base.catalog_dir(),
                &["generation-00000000000000000001"],
            )?;
            exact_names(
                &self.base.root.join("proposals"),
                &[&intent_name, &attempt_name],
            )?;
            intent_file.identity(&self.journal)?;
            attempt_file.identity(&self.journal)?;
            head.identity(&self.catalog)
        };
        self.base.read_verified_v3_snapshot_gate(
            &sealed,
            1,
            &intent.logical_id,
            key,
            codec,
            content_key,
            limits,
            stage,
            quota,
            current,
            consume,
        )
    }
}
