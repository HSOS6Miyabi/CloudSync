//! Explicit, one-pass managed preview publication. Reading only consumes
//! authenticated catalog metadata, a sealed stamp and immutable pack ranges.
use super::*;
use crate::desktop_preview::{Preview, ProfileBinding, Version};
use crate::local_managed_repository::{
    AuthenticatedManagedPreviewWitness, ManagedPreviewIndex, ManagedPreviewScope,
    ManagedPreviewWitness,
};
use crate::preview_pack::CurrentPreview;

const EDGE: u32 = 256;
const POLICY: &str = "CloudSync/managed-local/resident-only/preview-v1";

struct PassItem<'a> {
    #[cfg(feature = "resident-preview-worker")]
    lease: Option<resident_owner::ItemLease<'a>>,
    session: &'a ManagedSession,
    witness: ManagedPreviewWitness,
    policy: String,
    write: Option<ManagedPreviewPublicationGrant>,
}
impl AuthenticatedManagedPreviewWitness for PassItem<'_> {
    fn current_witness(
        &self,
        scope: &ManagedPreviewScope,
        path: &str,
    ) -> Option<ManagedPreviewWitness> {
        let w = &self.witness;
        // ManagedPreviewIndex separately reloads and validates the exact live
        // catalog and grants at every observation. The session is borrowed
        // immutably for this invocation only.
        (&w.scope == scope
            && w.current.relative_path == path
            && scope.owner_session == self.session.preview_session_id
            && self.session.authority.work_ok().is_ok())
        .then(|| w.clone())
    }
    #[cfg(feature = "resident-preview-worker")]
    fn current_native_worker_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<crate::local_managed_repository::ManagedNativePreviewWorkerGrant> {
        if w != &self.witness {
            return None;
        }
        self.lease.as_ref()?.witness(w, &self.policy)
    }
}
impl ManagedPreviewPublicationAuthority for PassItem<'_> {
    fn current_publication_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<ManagedPreviewPublicationGrant> {
        let g = self.write.as_ref()?;
        (g.witness == *w && g.active_policy_digest == self.policy).then(|| g.clone())
    }
}
fn media(path: &str) -> Option<bool> {
    match Path::new(path)
        .extension()?
        .to_str()?
        .to_ascii_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" => Some(false),
        "pdf" | "mp4" => Some(true),
        _ => None,
    }
}
enum Outcome {
    Hit(Preview),
    Published,
}
impl ManagedSession {
    #[cfg(feature = "resident-preview-worker")]
    pub fn open_with_preview_host(
        state: &Path,
        host: Box<dyn resident_owner::ResidentPreviewHost>,
    ) -> Result<Self> {
        let mut session = Self::open(state)?;
        session.preview_worker = Some(host);
        Ok(session)
    }
    pub(super) fn sync_with_previews(&self) -> Result<serde_json::Value> {
        let report = self.sync_once()?;
        let mut result = serde_json::to_value(&report)?;
        let (mut published, mut hits, mut deferred) = (0usize, 0usize, 0usize);
        // A preview failure must not roll back or falsely report failure of a
        // committed content sync. A separate pass can retry after interruption.
        let pass = (|| -> Result<()> {
            let p = &self.profile;
            let repo = LocalManagedRepository::open(
                &p.repository,
                p.public.binding.clone(),
                &p.public.repo_id,
                &self.authority,
            )?;
            let generation = repo.catalog_latest(&self.keys.catalog)?;
            for f in repo.read_catalog(generation, &self.keys.catalog)?.files() {
                if media(&f.path).is_none() {
                    continue;
                }
                if report.conflicts.contains(&f.path) || report.deferred.contains(&f.path) {
                    deferred += 1;
                    continue;
                }
                match self.preview_item(&f.path, true) {
                    Ok(Outcome::Published) => published += 1,
                    Ok(Outcome::Hit(_)) => hits += 1,
                    Err(_) => deferred += 1,
                }
            }
            Ok(())
        })();
        result["previews"] = serde_json::json!({"published":published,"hits":hits,"deferred":deferred,"scan_complete":pass.is_ok()});
        Ok(result)
    }
    /// Read-only, no sync, fallback, workspace file read or publication.
    pub fn read_packed_preview(&self, path: &str) -> Result<Preview> {
        match self.preview_item(path, false)? {
            Outcome::Hit(p) => Ok(p),
            Outcome::Published => anyhow::bail!("unexpected preview write"),
        }
    }
    fn preview_item(&self, path: &str, publish: bool) -> Result<Outcome> {
        let native = media(path).context("unsupported preview type")?;
        ensure!(
            crate::desktop_preview::valid_path(path) && !reserved_index(path),
            "invalid preview path"
        );
        #[cfg(not(feature = "resident-preview-worker"))]
        ensure!(!native, "resident worker unavailable");
        #[cfg(feature = "resident-preview-worker")]
        ensure!(
            !native || self.preview_worker.is_some(),
            "resident worker owner unavailable"
        );
        let boundary = self.preview_session_boundary()?;
        let facts = boundary.checked_facts()?;
        let p = &self.profile;
        let repo = LocalManagedRepository::open(
            &p.repository,
            p.public.binding.clone(),
            &p.public.repo_id,
            &self.authority,
        )?;
        let item = repo
            .current_preview_catalog_metadata(&self.keys.catalog, facts.catalog_generation, path)?
            .context("explicit preview directory metadata unavailable")?;
        let policy = blake3::hash(&serde_json::to_vec(&(
            POLICY,
            EDGE,
            native,
            facts.key_version,
        ))?)
        .to_hex()
        .to_string();
        let context = blake3::hash(&serde_json::to_vec(&(
            &policy,
            item.logical_id(),
            item.content_version(),
            item.digest(),
            item.size(),
            Path::new(path).extension().and_then(|e| e.to_str()),
        ))?)
        .to_hex()
        .to_string();
        let epoch = random_id()?;
        #[cfg(feature = "resident-preview-worker")]
        let lease = if native {
            let request = resident_owner::ItemRequest {
                session: facts.session_id.clone(),
                epoch: epoch.clone(),
                repository: facts.repo_id.clone(),
                workspace_identity: facts.workspace_id.clone(),
                catalog_generation: facts.catalog_generation,
                key_version: facts.key_version,
                policy_digest: policy.clone(),
                path: path.into(),
                logical_id: item.logical_id().into(),
                content_version: item.content_version().into(),
                directory_id: item.directory_id().into(),
                parent_id: item.parent_id().into(),
                digest: item.digest().into(),
                size: item.size(),
                publish,
            };
            Some(resident_owner::ItemLease::acquire(
                self.preview_worker
                    .as_deref()
                    .context("worker owner unavailable")?,
                request,
            )?)
        } else {
            None
        };
        let stamp = repo.preview_stamp(&self.keys.catalog, &context)?;
        let mut observed = None;
        let modified = match &stamp {
            Some((ns, digest)) => {
                ensure!(*digest == policy, "preview policy mismatch");
                *ns
            }
            None => {
                ensure!(publish, "no published preview stamp");
                #[cfg(feature = "resident-preview-worker")]
                if let Some(installation) = lease.as_ref() {
                    use crate::preview_pack::TrustedNativeWorkerProvision;
                    let reference = installation
                        .current_native_worker_reference()
                        .context("worker approval unavailable")?;
                    ensure!(
                        item.size() > 0
                            && item.size() <= reference.max_source_bytes.min(DATA_LIMIT),
                        "resident source exceeds approved limit"
                    );
                }
                // Metadata-only observation from a non-recall, pinned source.
                // render_verified independently hashes every byte before use.
                let mut file = p.workspace.clone();
                file.extend(path.split('/'));
                let mut lease = security::open_preview_metadata_read(&p.workspace, &file)?;
                let meta = lease.file().metadata()?;
                ensure!(meta.len() == item.size(), "preview size mismatch");
                let ns = u64::try_from(
                    meta.modified()?
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_nanos(),
                )?;
                lease.verify()?;
                observed = Some(lease);
                ns
            }
        };
        let profile = ProfileBinding {
            profile: facts.repo_id.clone(),
            root_identity: facts.workspace_id.clone(),
        };
        let scope = ManagedPreviewScope {
            profile: profile.clone(),
            owner_session: facts.session_id.clone(),
            owner_epoch: epoch,
            owner_generation: facts.catalog_generation,
            active_policy_generation: 1,
            active_policy_revision: 1,
            key_version: facts.key_version,
        };
        let current = CurrentPreview {
            profile,
            relative_path: path.into(),
            binding_id: crate::repository_key_codec::pack_binding(&facts.binding)?,
            logical_id: item.logical_id().into(),
            content_version: item.content_version().into(),
            directory_id: item.directory_id().into(),
            parent_id: item.parent_id().into(),
            source: Version {
                modified: modified.to_string(),
                size: item.size(),
                hash: item.digest().into(),
            },
            policy_revision: 1,
            key_version: facts.key_version,
            renderer_version: 1,
            max_edge: EDGE,
            self_hosted: true,
        };
        let witness = ManagedPreviewWitness {
            scope: scope.clone(),
            repo_id: facts.repo_id.clone(),
            catalog_generation: facts.catalog_generation,
            current,
        };
        let mut owner = PassItem {
            #[cfg(feature = "resident-preview-worker")]
            lease,
            session: self,
            witness,
            policy,
            write: None,
        };
        let expected = repo.latest_pack()?;
        if stamp.is_some() {
            let idx = ManagedPreviewIndex::new(&repo, &self.keys.catalog, scope.clone(), &owner)?;
            if let Ok(preview) = idx.read_current_preview(&scope.profile, path, &self.keys.manifest)
            {
                boundary.checked_facts()?;
                return Ok(Outcome::Hit(preview));
            }
        }
        ensure!(publish, "current packed preview unavailable");
        let local = if native {
            #[cfg(feature = "resident-preview-worker")]
            {
                use crate::preview_pack::TrustedNativeWorkerProvision;
                let installation = owner.lease.as_ref().context("worker unavailable")?;
                owner
                    .current_native_worker_grant(&owner.witness)
                    .context("shared worker grant unavailable")?;
                Some(
                    installation
                        .current_native_worker_reference()
                        .context("worker approval unavailable")?
                        .local_publication_reference()?,
                )
            }
            #[cfg(not(feature = "resident-preview-worker"))]
            {
                anyhow::bail!("worker unavailable")
            }
        } else {
            None
        };
        owner.write = Some(ManagedPreviewPublicationGrant {
            witness: owner.witness.clone(),
            expected_pack_generation: expected,
            grant_id: random_id()?,
            active_policy_digest: owner.policy.clone(),
            native_local_reference: local,
        });
        let result = if native {
            #[cfg(feature = "resident-preview-worker")]
            {
                self.publish_authorized_native_preview(
                    &scope,
                    path,
                    &owner,
                    owner.lease.as_ref().context("worker unavailable")?,
                    DATA_LIMIT,
                )?
            }
            #[cfg(not(feature = "resident-preview-worker"))]
            {
                anyhow::bail!("worker unavailable")
            }
        } else {
            self.publish_authorized_preview(
                &scope,
                path,
                &owner,
                PREVIEW_METADATA_LOCAL_READ_LIMIT,
            )?
        };
        boundary.checked_facts()?;
        ensure!(
            result.still_current && repo.latest_pack()? == result.manifest.generation,
            "preview publication superseded"
        );
        if let Some(mut lease) = observed {
            lease.verify()?;
            ensure!(
                lease
                    .file()
                    .metadata()?
                    .modified()?
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
                    == u128::from(modified),
                "preview source timestamp changed"
            );
            #[cfg(feature = "resident-preview-worker")]
            if let Some(installation) = owner.lease.as_ref() {
                use crate::preview_pack::TrustedNativeWorkerProvision;
                ensure!(
                    installation.current_native_worker_reference().is_some(),
                    "resident authorization retired before stamp"
                );
            }
            repo.publish_preview_stamp(
                &self.keys.catalog,
                &context,
                &(modified, owner.policy.clone()),
            )?
        }
        boundary.checked_facts()?;
        Ok(Outcome::Published)
    }
}
