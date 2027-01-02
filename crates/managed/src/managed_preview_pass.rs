//! One explicit preview publication pass: the catalog and the pack manifest are
//! read once, previews are committed in batches, and a closing generation drops
//! entries of deleted files and merges small packs. Packs that stay unused are removed later, see `reclaim`.
use super::*;
use crate::immutable_pack::{self, Domain, GroupMode, Manifest, PackBuilder};
use cloudsync_formats::pack_maintenance::{plan_reclaim, Limits as ReclaimLimits, PackUse};
use crate::preview_pack::{
    self, AuthorizedPreviewIndex, BatchItem, PreviewTicket, PreviewWorkerAuthority, RenderedPreview,
    StoredPreview,
};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    time::{Duration, Instant},
};

#[path = "managed_preview_reclaim.rs"]
mod reclaim;

/// Limits of `publish_preview_batch`.
const BATCH_ITEMS: usize = 128;
const BATCH_BYTES: usize = 8 * 1024 * 1024;
/// Slow renders are committed at least this often, so stopping loses little.
const BATCH_AGE: Duration = Duration::from_secs(30);
/// Unused pack descriptors tolerated before a generation is written only to drop them.
const UNUSED_PACKS: usize = 16;

struct PassEntry<'a> {
    current: CurrentPreview,
    policy: String,
    lease: Option<resident_owner::ItemLease<'a>>,
}
/// Grants exactly the admitted items, for this session and catalog generation.
/// ManagedPreviewIndex validates every witness against the catalog it read.
pub(super) struct PassAuthority<'a> {
    session: &'a ManagedSession,
    pub(super) scope: ManagedPreviewScope,
    repo_id: String,
    binding_id: String,
    catalog_generation: u64,
    items: RefCell<BTreeMap<String, PassEntry<'a>>>,
}
pub(super) struct Admission<'a> {
    pub(super) policy: String,
    lease: Option<resident_owner::ItemLease<'a>>,
    pub(super) context: String,
}
impl<'a> PassAuthority<'a> {
    pub(super) fn new(session: &'a ManagedSession, facts: &ManagedPreviewSessionFacts) -> Result<Self> {
        Ok(Self {
            session,
            scope: ManagedPreviewScope {
                profile: ProfileBinding {
                    profile: facts.repo_id.clone(),
                    root_identity: facts.workspace_id.clone(),
                },
                owner_session: facts.session_id.clone(),
                owner_epoch: random_id()?,
                owner_generation: facts.catalog_generation,
                active_policy_generation: 1,
                active_policy_revision: 1,
                key_version: facts.key_version,
            },
            repo_id: facts.repo_id.clone(),
            binding_id: cloudsync_formats::repository_key_codec::pack_binding(&facts.binding)?,
            catalog_generation: facts.catalog_generation,
            items: RefCell::default(),
        })
    }
    /// Checks the media type's owner approval and derives the stamp context.
    pub(super) fn request(
        &self,
        item: &AuthenticatedCatalogPreviewMetadata,
        publish: bool,
    ) -> Result<Admission<'a>> {
        let path = item.path();
        let native = media(path).context("unsupported preview type")?;
        let policy = policy_digest_for(native, self.scope.key_version)?;
        let lease = native
            .then(|| {
                let host = self
                    .session
                    .preview_worker
                    .as_deref()
                    .context("resident worker owner unavailable")?;
                resident_owner::ItemLease::acquire(
                    host,
                    resident_owner::ItemRequest {
                        session: self.scope.owner_session.clone(),
                        epoch: self.scope.owner_epoch.clone(),
                        repository: self.repo_id.clone(),
                        workspace_identity: self.scope.profile.root_identity.clone(),
                        catalog_generation: self.catalog_generation,
                        key_version: self.scope.key_version,
                        policy_digest: policy.clone(),
                        path: path.into(),
                        logical_id: item.logical_id().into(),
                        content_version: item.content_version().into(),
                        directory_id: item.directory_id().into(),
                        parent_id: item.parent_id().into(),
                        digest: item.digest().into(),
                        size: item.size(),
                        publish,
                    },
                )
            })
            .transpose()?;
        let context = stamp_context_for(
            &policy,
            item.logical_id(),
            item.content_version(),
            item.digest(),
            item.size(),
            path,
            lease.as_ref().map(|l| l.shared_reference()),
        )?;
        Ok(Admission { policy, lease, context })
    }
    pub(super) fn admit(
        &self,
        item: &AuthenticatedCatalogPreviewMetadata,
        modified: u64,
        admission: Admission<'a>,
    ) {
        let current = CurrentPreview {
            profile: self.scope.profile.clone(),
            relative_path: item.path().into(),
            binding_id: self.binding_id.clone(),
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
            key_version: self.scope.key_version,
            renderer_version: 1,
            max_edge: EDGE,
            self_hosted: true,
        };
        let Admission { policy, lease, .. } = admission;
        self.items
            .borrow_mut()
            .insert(item.path().into(), PassEntry { current, policy, lease });
    }
    fn retire(&self, path: &str) {
        self.items.borrow_mut().remove(path);
    }
}
impl AuthenticatedManagedPreviewWitness for PassAuthority<'_> {
    fn current_witness(&self, scope: &ManagedPreviewScope, path: &str) -> Option<ManagedPreviewWitness> {
        if scope != &self.scope
            || !self.session.preview_gate_active()
            || self.session.authority.work_ok().is_err()
        {
            return None;
        }
        Some(ManagedPreviewWitness {
            scope: self.scope.clone(),
            repo_id: self.repo_id.clone(),
            catalog_generation: self.catalog_generation,
            current: self.items.borrow().get(path)?.current.clone(),
        })
    }
    fn current_native_worker_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<ManagedNativePreviewWorkerGrant> {
        let items = self.items.borrow();
        let entry = items.get(&w.current.relative_path)?;
        if w.scope != self.scope || w.current != entry.current {
            return None;
        }
        entry.lease.as_ref()?.witness(w, &entry.policy)
    }
}

type CatalogIndex<'a, 's> = ManagedPreviewIndex<'a, 's, ProfileAuthority, PassAuthority<'s>>;
/// The catalog index plus this device's own worker approval, which publication
/// needs in addition to the shared one.
struct PassIndex<'a, 's> {
    catalog: &'a CatalogIndex<'a, 's>,
    #[cfg_attr(not(all(windows, feature = "resident-preview-worker")), allow(dead_code))]
    authority: &'a PassAuthority<'s>,
}
impl AuthorizedPreviewIndex for PassIndex<'_, '_> {
    fn current(&self, profile: &ProfileBinding, path: &str) -> Option<CurrentPreview> {
        self.catalog.current(profile, path)
    }
    fn current_preview_worker_authority(&self, profile: &ProfileBinding, path: &str) -> PreviewWorkerAuthority {
        self.catalog.current_preview_worker_authority(profile, path)
    }
    #[cfg(all(windows, feature = "resident-preview-worker"))]
    fn current_native_worker_local_reference(&self, _: &ProfileBinding, path: &str) -> Option<[u8; 32]> {
        use crate::preview_pack::TrustedNativeWorkerProvision;
        let items = self.authority.items.borrow();
        let reference = items.get(path)?.lease.as_ref()?.current_native_worker_reference()?;
        reference.local_publication_reference().ok()
    }
}

#[derive(Default)]
pub(super) struct Counts {
    pub(super) published: usize,
    pub(super) hits: usize,
    pub(super) deferred: usize,
    pub(super) removed_packs: usize,
}
enum Step {
    Hit,
    Ready(Ready),
}
struct Ready {
    path: String,
    size: u64,
    ticket: PreviewTicket,
    rendered: RenderedPreview,
    /// Stamp to publish after the commit: its context and the observed source time.
    stamp: Option<(String, u64)>,
}
struct Pass<'a, 's> {
    session: &'s ManagedSession,
    boundary: &'a ManagedPreviewSessionBoundary<'s>,
    repo: &'a LocalManagedRepository<'s, ProfileAuthority>,
    authority: &'a PassAuthority<'s>,
    catalog: &'a CatalogIndex<'a, 's>,
    head: Manifest,
    /// Packs already read and compared with their ID in this pass.
    intact: BTreeMap<String, bool>,
    batch: Vec<Ready>,
    batch_bytes: usize,
    batch_since: Instant,
    stage: Option<ManagedStage>,
}
impl<'a, 's> Pass<'a, 's> {
    fn index(&self) -> PassIndex<'a, 's> {
        PassIndex { catalog: self.catalog, authority: self.authority }
    }
    fn load_head(&mut self) -> Result<()> {
        self.boundary.checked_facts()?;
        let binding = &self.authority.binding_id;
        self.head = match self.repo.latest_pack()? {
            0 => Manifest {
                generation: 0,
                binding_id: binding.clone(),
                entries: BTreeMap::new(),
                packs: BTreeMap::new(),
                tombstones: BTreeMap::new(),
            },
            n => immutable_pack::load_manifest(self.repo, binding, n, &self.session.keys.manifest)?,
        };
        Ok(())
    }
    fn stage(&mut self) -> Result<PathBuf> {
        if self.stage.is_none() {
            #[cfg(test)]
            fixture_scope_preview_phase("private_stage");
            self.stage = Some(stage_dir(&self.session.state)?);
        }
        Ok(self.stage.as_ref().context("preview stage unavailable")?.path().to_owned())
    }
    fn item(&mut self, item: &AuthenticatedCatalogPreviewMetadata) -> Result<Step> {
        let path = item.path();
        #[cfg(not(all(windows, feature = "resident-preview-worker")))]
        ensure!(media(path) == Some(false), "resident worker unavailable");
        let admission = self.authority.request(item, true)?;
        #[cfg(test)]
        fixture_scope_preview_phase("stamp_read");
        let stamp = self.repo.preview_stamp(&self.session.keys.catalog, &admission.context)?;
        let (modified, new_stamp) = match stamp {
            Some((modified, policy)) => {
                ensure!(policy == admission.policy, "preview policy mismatch");
                (modified, None)
            }
            None => {
                #[cfg(all(windows, feature = "resident-preview-worker"))]
                if let Some(lease) = &admission.lease {
                    use crate::preview_pack::TrustedNativeWorkerProvision;
                    let reference = lease
                        .current_native_worker_reference()
                        .context("worker approval unavailable")?;
                    ensure!(
                        item.size() > 0 && item.size() <= reference.max_source_bytes.min(DATA_LIMIT),
                        "resident source exceeds approved limit"
                    );
                }
                #[cfg(test)]
                fixture_scope_preview_phase("source_metadata");
                let modified = self.session.preview_source_modified(path, item.size())?;
                (modified, Some((admission.context.clone(), modified)))
            }
        };
        self.authority.admit(item, modified, admission);
        let step = self.prepare(item, new_stamp);
        if !matches!(step, Ok(Step::Ready(_))) {
            self.authority.retire(path);
        }
        step
    }
    fn prepare(
        &mut self,
        item: &AuthenticatedCatalogPreviewMetadata,
        stamp: Option<(String, u64)>,
    ) -> Result<Step> {
        let index = self.index();
        let ticket = preview_pack::capture(&index, &self.authority.scope.profile, item.path())?;
        // Without a stamp nothing proves which source time the stored preview
        // belongs to, so only a render can supply it.
        let stored = if stamp.is_some() {
            StoredPreview::Absent
        } else {
            preview_pack::stored_preview(&index, &ticket, &self.head)?
        };
        let reused = match stored {
            StoredPreview::Current if self.pack_intact(item.logical_id()) => return Ok(Step::Hit),
            StoredPreview::OtherDirectory => preview_pack::reuse_stored_preview(
                self.repo,
                &index,
                &ticket,
                &self.head,
                &self.session.keys.manifest,
            )
            .ok(),
            _ => None,
        };
        let rendered = match reused {
            Some(rendered) => rendered,
            None => self.render(item.path(), &ticket)?,
        };
        Ok(Step::Ready(Ready { path: item.path().into(), size: item.size(), ticket, rendered, stamp }))
    }
    fn pack_intact(&mut self, logical_id: &str) -> bool {
        let Some(pack) = self
            .head
            .entries
            .get(&format!("preview:{logical_id}"))
            .and_then(|e| self.head.packs.get(&e.pack_id))
        else {
            return false;
        };
        if let Some(known) = self.intact.get(&pack.id) {
            return *known;
        }
        let intact = self.repo.pack_intact(pack);
        self.intact.insert(pack.id.clone(), intact);
        intact
    }
    fn render(&mut self, path: &str, ticket: &PreviewTicket) -> Result<RenderedPreview> {
        let stage = self.stage()?;
        let index = self.index();
        let source = WorkspacePreviewSource { authority: &self.session.authority, relative: path };
        #[cfg(test)]
        fixture_scope_preview_phase("render_verified");
        #[cfg(all(windows, feature = "resident-preview-worker"))]
        if media(path) == Some(true) {
            let items = self.authority.items.borrow();
            let lease = items.get(path).and_then(|e| e.lease.as_ref()).context("worker unavailable")?;
            let renderer = preview_pack::NativeRenderer::from_owner(lease)?;
            let limit = DATA_LIMIT.min(renderer.source_limit());
            return preview_pack::render_verified(&index, ticket, &source, &renderer, limit, &stage);
        }
        preview_pack::render_verified(
            &index,
            ticket,
            &source,
            &ManagedImageRenderer,
            PREVIEW_METADATA_LOCAL_READ_LIMIT,
            &stage,
        )
    }
    fn push(&mut self, ready: Ready, counts: &mut Counts) -> Result<()> {
        let bytes = ready.rendered.preview().bytes.len();
        if self.batch.len() == BATCH_ITEMS
            || self.batch_bytes + bytes > BATCH_BYTES
            || !self.batch.is_empty() && self.batch_since.elapsed() >= BATCH_AGE
        {
            self.flush(counts)?;
        }
        if self.batch.is_empty() {
            self.batch_since = Instant::now();
        }
        self.batch_bytes += bytes;
        self.batch.push(ready);
        Ok(())
    }
    fn flush(&mut self, counts: &mut Counts) -> Result<()> {
        self.batch_bytes = 0;
        let all = std::mem::take(&mut self.batch);
        if all.is_empty() {
            return Ok(());
        }
        let index = self.index();
        // One file that lost its authorization must not fail the whole batch.
        let batch: Vec<&Ready> = all
            .iter()
            .filter(|r| {
                preview_pack::still_publishable(&index, &BatchItem { ticket: &r.ticket, rendered: &r.rendered })
            })
            .collect();
        let result = if batch.is_empty() { Ok(0) } else { self.publish(&batch) };
        for ready in &all {
            self.authority.retire(&ready.path);
        }
        match result {
            Ok(published) => {
                counts.published += published;
                counts.deferred += all.len() - published;
                Ok(())
            }
            Err(_err) => {
                #[cfg(test)]
                fixture_scope_preview_failure(&_err);
                counts.deferred += all.len();
                // Another device may have published first. Later batches
                // continue on its generation, this one waits for the next pass.
                self.load_head()
            }
        }
    }
    fn publish(&mut self, batch: &[&Ready]) -> Result<usize> {
        self.boundary.checked_facts()?;
        let stage = self.stage()?;
        let index = self.index();
        let items: Vec<_> = batch
            .iter()
            .map(|r| BatchItem { ticket: &r.ticket, rendered: &r.rendered })
            .collect();
        #[cfg(test)]
        fixture_scope_preview_phase("pack_publish");
        let keys = &self.session.keys;
        let done = preview_pack::publish_preview_batch(
            self.repo,
            &index,
            &items,
            self.head.generation,
            &keys.manifest,
            &stage,
        )?;
        self.head = done.manifest;
        self.boundary.checked_facts()?;
        #[cfg(test)]
        fixture_scope_preview_phase("stamp_publish");
        let mut published = 0;
        for ready in batch {
            let current = ready.ticket.current_context();
            if done.current.get(&current.logical_id) != Some(&true) {
                continue;
            }
            if let Some((context, modified)) = &ready.stamp {
                let stamped = self.session.preview_source_modified(&ready.path, ready.size).and_then(|now| {
                    ensure!(now == *modified, "preview source timestamp changed");
                    let policy = policy_digest_for(media(&ready.path) == Some(true), current.key_version)?;
                    self.repo.publish_preview_stamp(&keys.catalog, context, &(*modified, policy))
                });
                if let Err(_err) = stamped {
                    #[cfg(test)]
                    fixture_scope_preview_failure(&_err);
                    continue;
                }
            }
            published += 1;
        }
        Ok(published)
    }
    /// Closing generation. It removes references only; the packs stay stored.
    fn tidy(&mut self) -> Result<()> {
        let dropped: BTreeSet<String> = self
            .head
            .entries
            .iter()
            .filter(|(_, e)| {
                e.identity.domain == Domain::Preview && !self.catalog.lists_file(&e.identity.logical_id)
            })
            .map(|(key, _)| key.clone())
            .collect();
        let mut packs: BTreeMap<String, PackUse<immutable_pack::PackClass>> = self
            .head
            .packs
            .iter()
            .filter(|(_, p)| p.domain == Domain::Preview)
            .map(|(id, p)| (id.clone(), PackUse { group: p.class.clone(), payload: p.payload_len, live: 0 }))
            .collect();
        let mut kept: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (key, entry) in &self.head.entries {
            if let Some(pack) = packs.get_mut(&entry.pack_id).filter(|_| !dropped.contains(key)) {
                pack.live += entry.stored_len;
                kept.entry(&entry.pack_id).or_default().push(&entry.identity.logical_id);
            }
        }
        let plan = plan_reclaim(
            &packs,
            ReclaimLimits {
                target: immutable_pack::DEFAULT_PREVIEW_SOFT as u64,
                max_bytes: BATCH_BYTES as u64,
                max_groups: 64,
            },
        );
        let unused = packs.values().filter(|p| p.live == 0).count();
        if dropped.is_empty() && plan.is_empty() && unused <= UNUSED_PACKS.max(packs.len() / 4) {
            return Ok(());
        }
        let moves: Vec<Vec<String>> = plan
            .values()
            .map(|ids| {
                ids.iter()
                    .flat_map(|id| kept.get(id.as_str()).into_iter().flatten())
                    .map(|id| (*id).to_owned())
                    .collect()
            })
            .collect();
        let codec = &self.session.keys.manifest;
        let (mut stages, mut entries) = (Vec::new(), Vec::new());
        if !moves.is_empty() {
            let builder = PackBuilder::new(self.stage()?, immutable_pack::DEFAULT_PREVIEW_SOFT)?;
            for ids in &moves {
                let records = ids
                    .iter()
                    .map(|id| immutable_pack::copy_live_record(self.repo, &self.head, id, Domain::Preview))
                    .collect::<Result<Vec<_>>>()?;
                let (packs, moved) = builder.build(Domain::Preview, &records, GroupMode::Directory, codec)?;
                stages.extend(packs);
                entries.extend(moved);
            }
        }
        self.boundary.checked_facts()?;
        self.head = immutable_pack::tidy_previews(self.repo, &self.head, &dropped, &stages, entries, codec)?;
        Ok(())
    }
}

#[cfg(test)]
thread_local! {static FIXTURE_NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };}
fn now_ms() -> Result<u64> {
    #[cfg(test)]
    if let Some(now) = FIXTURE_NOW.get() {
        return Ok(now);
    }
    Ok(u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?)
}

impl ManagedSession {
    /// Modification time of an ordinary, fully local source of the catalog's
    /// size. Its content is hashed when it is rendered.
    fn preview_source_modified(&self, path: &str, size: u64) -> Result<u64> {
        let root = &self.profile.workspace;
        let mut file = root.clone();
        file.extend(path.split('/'));
        let mut lease = security::open_preview_metadata_read(root, &file)?;
        let meta = lease.file().metadata()?;
        ensure!(meta.len() == size, "preview size mismatch");
        let modified = meta.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos();
        lease.verify()?;
        Ok(u64::try_from(modified)?)
    }
    /// An error means the scan stopped early; committed batches stay valid.
    /// The result tells whether the closing cleanup also succeeded.
    pub(super) fn publish_previews(
        &self,
        report: &crate::managed_local_profile::managed_sync::SyncReport,
        counts: &mut Counts,
        #[cfg(test)] verify_admission: Option<&dyn Fn(&str) -> Result<bool>>,
    ) -> Result<bool> {
        self.ensure_preview_gate_active()?;
        #[cfg(test)]
        fixture_scope_preview_phase("session_boundary");
        let boundary = self.preview_session_boundary()?;
        let facts = boundary.checked_facts()?;
        let p = &self.profile;
        let repo = LocalManagedRepository::open(
            &p.repository,
            p.public.binding.clone(),
            &p.public.repo_id,
            &self.authority,
        )?;
        #[cfg(test)]
        fixture_scope_preview_phase("catalog_metadata");
        // Sorted by path, so files of one directory share batches and packs.
        // A path without metadata has no directory a preview could belong to.
        let found = RefCell::new(BTreeMap::<String, Option<AuthenticatedCatalogPreviewMetadata>>::new());
        repo.for_each_current_preview_catalog_metadata(
            &self.keys.catalog,
            facts.catalog_generation,
            |path| {
                if media(path).is_none() {
                    return false;
                }
                found.borrow_mut().insert(path.to_owned(), None);
                cloudsync_formats::desktop_preview::valid_path(path) && !reserved_index(path)
            },
            |item| {
                found.borrow_mut().insert(item.path().to_owned(), Some(item.clone()));
                Ok(())
            },
        )?;
        let authority = PassAuthority::new(self, facts)?;
        let catalog = ManagedPreviewIndex::new(&repo, &self.keys.catalog, authority.scope.clone(), &authority)?;
        let mut pass = Pass {
            session: self,
            boundary: &boundary,
            repo: &repo,
            authority: &authority,
            catalog: &catalog,
            head: Manifest {
                generation: 0,
                binding_id: String::new(),
                entries: BTreeMap::new(),
                packs: BTreeMap::new(),
                tombstones: BTreeMap::new(),
            },
            intact: BTreeMap::new(),
            batch: Vec::new(),
            batch_bytes: 0,
            batch_since: Instant::now(),
            stage: None,
        };
        pass.load_head()?;
        for (path, item) in found.into_inner() {
            // Revoking the gate stops the pass between two files.
            self.ensure_preview_gate_active()?;
            // Controlled scope fixture only.
            #[cfg(test)]
            if let Some(verify) = verify_admission {
                if !verify(&path)? {
                    continue;
                }
            }
            if report.conflicts.contains(&path) || report.deferred.contains(&path) {
                counts.deferred += 1;
                continue;
            }
            #[cfg(test)]
            fixture_scope_preview_call(&path);
            let step = item
                .context("explicit preview directory metadata unavailable")
                .and_then(|item| pass.item(&item));
            match step {
                Ok(Step::Hit) => counts.hits += 1,
                Ok(Step::Ready(ready)) => pass.push(ready, counts)?,
                Err(_err) => {
                    #[cfg(test)]
                    fixture_scope_preview_failure(&_err);
                    counts.deferred += 1;
                }
            }
            #[cfg(test)]
            if let Some(verify) = verify_admission {
                ensure!(verify(&path)?, "scoped preview item admission changed");
            }
        }
        pass.flush(counts)?;
        // Neither step can undo or fail the committed previews.
        let cleanup = pass.tidy().and_then(|()| pass.reclaim(now_ms()?));
        counts.removed_packs = cleanup.as_ref().map_or(0, |done| done.packs);
        #[cfg(test)]
        if let Err(err) = &cleanup {
            eprintln!("preview cleanup stopped: {err:#}");
        }
        Ok(cleanup.is_ok())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::local_managed_repository as repository;
    use crate::managed_local_profile::managed_sync::SyncReport;

    const MASTER: &str = "synthetic preview pass master";
    struct Fixture {
        _root: tempfile::TempDir,
        base: PathBuf,
        workspace: PathBuf,
        repo: PathBuf,
        public: PublicProfile,
        session: ManagedSession,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let root = tempfile::Builder::new()
                .prefix("preview-pass-")
                .tempdir_in(security::existing_dir(&std::env::temp_dir())?)?;
            let base = root.path().canonicalize()?.join("private");
            security::create_private(&base)?;
            let workspace = security::new_path(&base.join("workspace"))?;
            security::create_private(&workspace)?;
            let repo = security::new_path(&base.join("repository"))?;
            let state=base.join("state");
            let preflight=Self::plan(&state,&workspace,&repo,true,true)?;
            run_registered(preflight,Action::Init{workspace:workspace.clone(),repository:repo.clone(),compression:Compression::Zstd,content_crypt:true})?;
            let session=Self::open(&state,&workspace,&repo)?;
            let public=session.profile.public.clone();
            for folder in ["Projects", "Projects/A", "Projects/B"] {
                session.execute(Action::MakeDirectory { path: folder.into(), expected: Self::generation(&session)? })?;
                security::create_private(&workspace.join(folder.replace('/', "\\")))?;
            }
            Ok(Self { _root: root, base, workspace, repo, public, session })
        }
        fn plan(state:&Path,workspace:&Path,repo:&Path,fresh:bool,new_repo:bool)->Result<ManagedFamilyPreflight>{
            let id=if state.file_name().and_then(|n|n.to_str())==Some("state"){"preview-main"}else{"preview-reader"};
            let cfg:cloudsync_store::remote_store::Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":repo},"credentials":{}}))?;
            let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight(id,workspace,state,"managed-local",false,cloudsync_base::processor_family::ProcessorFamily::CloudSync,&cfg,fresh)?;
            ManagedFamilyPreflight::new(route,cfg,workspace,state,fresh.then_some(repo),"managed-local",fresh,new_repo,fresh)
        }
        fn open(state:&Path,workspace:&Path,repo:&Path)->Result<ManagedSession>{
            ManagedSession::open_registered_master(std::sync::Arc::new(Self::plan(state,workspace,repo,false,false)?.open_existing()?),Zeroizing::new(MASTER.into()))
        }
        fn session(state: &Path, workspace: &Path, repo: &Path, _public: &PublicProfile) -> Result<ManagedSession> {
            std::env::set_var(MASTER_ENV,MASTER);
            run_registered(Self::plan(state,workspace,repo,true,false)?,Action::Attach{workspace:workspace.to_owned(),repository:repo.to_owned()})?;
            Self::open(state,workspace,repo)
        }
        fn generation(session: &ManagedSession) -> Result<u64> {
            session.execute(Action::List)?["profile"]["generation"].as_u64().context("fixture generation")
        }
        fn file(&self, path: &str) -> PathBuf {
            self.workspace.join(path.replace('/', "\\"))
        }
        fn put(&self, path: &str, shade: u8) -> Result<()> {
            let file = self.file(path);
            if file.exists() {
                fs::remove_file(&file)?;
            }
            security::fixture_write_owned_file(&file, &png(shade)?)?;
            let done = self
                .session
                .execute(Action::Put { path: path.into(), expected: Self::generation(&self.session)? })?;
            ensure!(done["status"] == "committed", "fixture put: {done}");
            Ok(())
        }
        fn pass(&self) -> Result<(usize, usize, usize)> {
            let mut counts = Counts::default();
            ensure!(self.session.publish_previews(&SyncReport::default(), &mut counts, None)?, "cleanup failed");
            Ok((counts.published, counts.hits, counts.deferred))
        }
        fn head(&self) -> Result<Manifest> {
            let repo = LocalManagedRepository::open(
                &self.repo,
                self.public.binding.clone(),
                &self.public.repo_id,
                &self.session.authority,
            )?;
            let binding = cloudsync_formats::repository_key_codec::pack_binding(&self.public.binding)?;
            immutable_pack::load_manifest(&repo, &binding, repo.latest_pack()?, &self.session.keys.manifest)
        }
        fn shade(session: &ManagedSession, path: &str) -> Result<u8> {
            let preview = session.read_packed_preview(path)?;
            Ok(image::load_from_memory(&preview.bytes)?.to_rgb8().get_pixel(0, 0).0[0])
        }
    }
    fn png(shade: u8) -> Result<Vec<u8>> {
        let mut out = std::io::Cursor::new(Vec::new());
        image::RgbImage::from_pixel(64, 32, image::Rgb([shade, 83, 29])).write_to(&mut out, image::ImageFormat::Png)?;
        Ok(out.into_inner())
    }

    // Each test owns an isolated real registration directory; never mutate
    // process-global LOCALAPPDATA or the user's registered profiles.
    fn fixture_child(name:&str)->Result<bool>{
        if std::env::var("CS_REGISTERED_PREVIEW_PASS_CHILD").ok().as_deref()==Some(name){return Ok(true);}
        let root=tempfile::tempdir()?;
        let module=module_path!().split_once("::").context("fixture module path")?.1;
        let full=format!("{module}::{name}");
        let output=std::process::Command::new(std::env::current_exe()?)
            .args(["--exact",&full,"--nocapture"]).env("LOCALAPPDATA",root.path())
            .env("CS_REGISTERED_PREVIEW_PASS_CHILD",name).env(MASTER_ENV,MASTER).output()?;
        ensure!(output.status.success()&&String::from_utf8_lossy(&output.stdout).contains("1 passed"),"registered preview fixture failed: {} {}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
        Ok(false)
    }

    #[test]
    fn one_pass_batches_previews_reuses_moved_ones_and_drops_deleted_ones() -> Result<()> {
        if !fixture_child("one_pass_batches_previews_reuses_moved_ones_and_drops_deleted_ones")? {return Ok(());}
        let f = Fixture::new()?;
        for i in 0..12u8 {
            f.put(&format!("Projects/{}/{i:02}.png", if i < 9 { "A" } else { "B" }), i * 10)?;
        }
        repository::fixture_reset_preview_access_counts();
        assert_eq!(f.pass()?, (12, 0, 0));
        // Authorization checks no longer read the whole catalog for every file.
        assert!(repository::fixture_catalog_reads() < 24, "{}", repository::fixture_catalog_reads());
        let head = f.head()?;
        assert_eq!((head.generation, head.entries.len(), head.packs.len()), (1, 12, 2));
        assert_eq!(f.pass()?, (0, 12, 0));
        assert_eq!(f.head()?.generation, 1);

        // Another device reads previews without opening any original file.
        let other = security::new_path(&f.base.join("other"))?;
        security::create_private(&other)?;
        let reader = Fixture::session(&f.base.join("other-state"), &other, &f.repo, &f.public)?;
        repository::fixture_reset_preview_access_counts();
        assert_eq!(Fixture::shade(&reader, "Projects/A/03.png")?, 30);
        assert_eq!(repository::fixture_preview_access_counts().0, 0);

        fs::rename(f.file("Projects/A/00.png"), f.file("Projects/B/00.png"))?;
        f.session.execute(Action::Rename {
            from: "Projects/A/00.png".into(),
            to: "Projects/B/00.png".into(),
            expected: Fixture::generation(&f.session)?,
        })?;
        // The moved file cannot be rendered now, so its preview must be reused.
        fs::write(f.file("Projects/B/00.png"), b"not an image")?;
        fs::remove_file(f.file("Projects/A/01.png"))?;
        f.session.execute(Action::Delete {
            path: "Projects/A/01.png".into(),
            expected: Fixture::generation(&f.session)?,
        })?;
        f.put("Projects/A/02.png", 222)?;
        assert_eq!(f.pass()?, (2, 9, 0));
        let head = f.head()?;
        assert_eq!((head.entries.len(), head.tombstones.len()), (11, 0));
        assert_eq!(Fixture::shade(&f.session, "Projects/B/00.png")?, 0);
        assert_eq!(Fixture::shade(&f.session, "Projects/A/02.png")?, 222);
        assert!(reader.read_packed_preview("Projects/A/01.png").is_err());
        assert_eq!(f.pass()?, (0, 11, 0));
        Ok(())
    }

    #[test]
    fn repeated_edits_keep_the_pack_count_bounded() -> Result<()> {
        if !fixture_child("repeated_edits_keep_the_pack_count_bounded")? {return Ok(());}
        let f = Fixture::new()?;
        for i in 0..10u8 {
            f.put(&format!("Projects/A/{i:02}.png"), i)?;
        }
        f.pass()?;
        for round in 0..24u8 {
            f.put(&format!("Projects/A/{:02}.png", round % 10), 100 + round)?;
            assert_eq!(f.pass()?, (1, 9, 0));
            let packs = f.head()?.packs.len();
            assert!(packs <= 8 + UNUSED_PACKS, "{packs} packs listed after round {round}");
        }
        let head = f.head()?;
        let used: BTreeSet<_> = head.entries.values().map(|e| &e.pack_id).collect();
        assert!(used.len() < 8, "{} packs in use", used.len());
        for i in 0..10u8 {
            let last = if i < 4 { 120 + i } else { 110 + i };
            assert_eq!(Fixture::shade(&f.session, &format!("Projects/A/{i:02}.png"))?, last);
        }
        Ok(())
    }

    #[test]
    fn changed_sources_are_refused_and_damaged_packs_are_rendered_again() -> Result<()> {
        if !fixture_child("changed_sources_are_refused_and_damaged_packs_are_rendered_again")? {return Ok(());}
        let f = Fixture::new()?;
        let path = "Projects/A/photo.png";
        f.put(path, 40)?;
        let good = fs::read(f.file(path))?;
        let mut changed = good.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        fs::write(f.file(path), &changed)?;
        assert_eq!(f.pass()?, (0, 0, 1));
        fs::write(f.file(path), &good)?;
        assert_eq!(f.pass()?, (1, 0, 0));

        let pack = f.repo.join("packs").join(f.head()?.packs.keys().next().context("fixture pack")?);
        let mut bytes = fs::read(&pack)?;
        bytes[0] ^= 1;
        fs::write(&pack, &bytes)?;
        assert!(f.session.read_packed_preview(path).is_err());
        assert_eq!(f.pass()?, (1, 0, 0));
        assert_eq!(Fixture::shade(&f.session, path)?, 40);
        Ok(())
    }

    /// A reader that loaded the head just before another device replaced it
    /// continues on the new one; a removed pack is never reported as damage.
    #[test]
    fn readers_follow_a_head_that_moves_while_they_read() -> Result<()> {
        if !fixture_child("readers_follow_a_head_that_moves_while_they_read")? {return Ok(());}
        let f = Fixture::new()?;
        let path = "Projects/A/photo.png";
        f.put(path, 40)?;
        f.pass()?;
        let repo = LocalManagedRepository::open(
            &f.repo,
            f.public.binding.clone(),
            &f.public.repo_id,
            &f.session.authority,
        )?;
        let binding = cloudsync_formats::repository_key_codec::pack_binding(&f.public.binding)?;
        let codec = &f.session.keys.manifest;
        let old = f.head()?;
        let (id, pack) = old.entries.values().map(|e| (e.identity.logical_id.clone(), e.pack_id.clone())).next().context("entry")?;
        let calls = std::cell::Cell::new(0);
        let read = |generation: u64| -> Result<Vec<u8>> {
            let manifest = immutable_pack::load_manifest(&repo, &binding, generation, codec)?;
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                // The other device publishes and removes the replaced pack.
                f.put(path, 90)?;
                f.pass()?;
                fs::remove_file(f.repo.join("packs").join(&pack))?;
            }
            immutable_pack::read_loaded_preview(&repo, &manifest, &id, codec)
        };
        let bytes = repo.at_latest_pack(read)?;
        assert_eq!(calls.get(), 2);
        assert_eq!(image::load_from_memory(&bytes)?.to_rgb8().get_pixel(0, 0).0[0], 90);

        let current = f.head()?.entries.values().next().context("entry")?.pack_id.clone();
        fs::remove_file(f.repo.join("packs").join(current))?;
        let error = repo.at_latest_pack(read).err().context("removed pack was read")?;
        assert_eq!(calls.get(), 3);
        assert_eq!(error.to_string(), "preview absent");
        // The next pass renders it again.
        assert_eq!(f.pass()?, (1, 0, 0));
        assert_eq!(Fixture::shade(&f.session, path)?, 90);
        Ok(())
    }

    const DAY: u64 = 24 * 3_600_000;
    impl Fixture {
        /// One pass on the given day, after an edit that advances the head.
        fn day(&self, day: f64, shade: u8) -> Result<usize> {
            self.put("Projects/A/edited.png", shade)?;
            self.idle_day(day)
        }
        fn idle_day(&self, day: f64) -> Result<usize> {
            FIXTURE_NOW.set(Some((day * DAY as f64) as u64));
            let mut counts = Counts::default();
            let clean = self.session.publish_previews(&SyncReport::default(), &mut counts, None);
            FIXTURE_NOW.set(None);
            ensure!(counts.deferred == 0, "a preview was deferred");
            clean?;
            Ok(counts.removed_packs)
        }
        fn stored(&self) -> Result<BTreeSet<String>> {
            fs::read_dir(self.repo.join("packs"))?
                .map(|e| e?.file_name().into_string().map_err(|_| anyhow::anyhow!("pack name")))
                .collect()
        }
        /// A day 1000 repository with one replaced pack, and that pack's name.
        fn replaced() -> Result<(Self, String)> {
            let f = Self::new()?;
            f.put("Projects/B/kept.png", 7)?;
            f.day(1000.0, 10)?;
            let before = f.head()?;
            f.day(1000.1, 11)?;
            let used: BTreeSet<_> = f.head()?.entries.values().map(|e| e.pack_id.clone()).collect();
            let old = before.packs.keys().find(|id| !used.contains(*id)).context("replaced pack")?.clone();
            Ok((f, old))
        }
    }

    #[test]
    fn unused_packs_are_removed_only_after_a_week_and_later_generations() -> Result<()> {
        if !fixture_child("unused_packs_are_removed_only_after_a_week_and_later_generations")? {return Ok(());}
        let (f, old) = Fixture::replaced()?;
        // Without a newer generation no wait is long enough.
        for day in [1002.0, 1004.0, 1006.0, 1008.0, 1010.0] {
            assert_eq!(f.idle_day(day)?, 0);
        }
        assert_eq!(f.day(1010.1, 12)?, 1);
        assert!(!f.stored()?.contains(&old));
        // Pack 11 was replaced on day 1010 and waits on its own.
        for day in [1012.0, 1014.0, 1016.0] {
            assert_eq!(f.day(day, day as u8)?, 0);
        }
        assert_eq!(f.day(1017.2, 13)?, 1);
        assert_eq!(Fixture::shade(&f.session, "Projects/A/edited.png")?, 13);
        assert_eq!(Fixture::shade(&f.session, "Projects/B/kept.png")?, 7);
        let head = f.head()?;
        assert!(head.packs.keys().all(|id| f.stored().is_ok_and(|s| s.contains(id))));
        // Every generation file is still there.
        assert_eq!(fs::read_dir(f.repo.join("pack-generations"))?.count() as u64, head.generation);
        Ok(())
    }

    /// Removal relies on this: a publisher can never store a pack under the name
    /// of one that is waiting for removal.
    #[test]
    fn a_pack_name_never_returns() -> Result<()> {
        if !fixture_child("a_pack_name_never_returns")? {return Ok(());}
        let f = Fixture::new()?;
        for i in 0..3u8 {
            f.put(&format!("Projects/A/{i}.png"), i)?;
        }
        f.pass()?;
        let head = f.head()?;
        let first = f.stored()?;

        // Merging copies the sealed records, so only the footer can differ.
        let repo = LocalManagedRepository::open(
            &f.repo,
            f.public.binding.clone(),
            &f.public.repo_id,
            &f.session.authority,
        )?;
        let stage = stage_dir(&f.session.state)?;
        let builder = PackBuilder::new(stage.path().to_owned(), immutable_pack::DEFAULT_PREVIEW_SOFT)?;
        let build = || -> Result<(String, Vec<String>)> {
            let records = head
                .entries
                .values()
                .map(|e| immutable_pack::copy_live_record(&repo, &head, &e.identity.logical_id, Domain::Preview))
                .collect::<Result<Vec<_>>>()?;
            let (packs, entries) =
                builder.build(Domain::Preview, &records, GroupMode::Directory, &f.session.keys.manifest)?;
            ensure!(packs.len() == 1, "fixture pack count");
            Ok((packs[0].info().id.clone(), entries.into_iter().map(|e| e.stored_digest).collect()))
        };
        let (one, two) = (build()?, build()?);
        assert_eq!(one.1, two.1);
        assert_ne!(one.0, two.0);
        assert!(!first.contains(&one.0) && !first.contains(&two.0));

        // Interrupted after storing the pack and before publishing the head.
        fs::remove_file(f.repo.join("pack-generations").join(format!("generation-{:020}", 1)))?;
        assert_eq!(f.pass()?, (3, 0, 0));
        let retried = f.head()?;
        assert!(!retried.packs.is_empty() && retried.packs.keys().all(|id| !first.contains(id)));
        assert!(first.is_subset(&f.stored()?));
        Ok(())
    }

    #[test]
    fn moving_the_clock_never_shortens_the_wait_to_one_jump() -> Result<()> {
        if !fixture_child("moving_the_clock_never_shortens_the_wait_to_one_jump")? {return Ok(());}
        let (f, old) = Fixture::replaced()?;
        // A plausible jump counts three days, a longer one starts over.
        f.day(1029.0, 20)?;
        f.day(1029.1, 21)?;
        f.day(1029.2, 22)?;
        assert!(f.stored()?.contains(&old));
        f.day(1100.0, 23)?;
        f.day(1103.0, 24)?;
        f.day(1106.0, 25)?;
        // Backwards: also starts over.
        f.day(900.0, 26)?;
        f.day(903.0, 27)?;
        f.day(906.0, 28)?;
        assert!(f.stored()?.contains(&old));
        // Many runs within one hour are one run and no time.
        for shade in 30..36 {
            f.day(906.01, shade)?;
        }
        assert!(f.stored()?.contains(&old));
        assert!(f.day(907.2, 40)? >= 1);
        assert!(!f.stored()?.contains(&old));
        Ok(())
    }

    #[test]
    fn an_unreadable_generation_or_a_busy_or_changed_pack_is_kept() -> Result<()> {
        if !fixture_child("an_unreadable_generation_or_a_busy_or_changed_pack_is_kept")? {return Ok(());}
        use std::os::windows::fs::OpenOptionsExt;
        let (f, old) = Fixture::replaced()?;
        for day in [1003.0, 1006.0] {
            f.day(day, day as u8)?;
        }
        let first = f.repo.join("pack-generations").join(format!("generation-{:020}", 1));
        let good = fs::read(&first)?;
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 1;
        fs::write(&first, &bad)?;
        f.day(1009.0, 50)?;
        assert!(f.stored()?.contains(&old));
        fs::write(&first, &good)?;

        let pack = f.repo.join("packs").join(&old);
        let reader = fs::OpenOptions::new().read(true).share_mode(7).open(&pack)?;
        f.day(1010.0, 51)?;
        assert!(f.stored()?.contains(&old));
        drop(reader);
        // Same name and length, other bytes: not the pack we recorded.
        let bytes = fs::read(&pack)?;
        let mut other = bytes.clone();
        other[0] ^= 1;
        fs::write(&pack, &other)?;
        f.day(1010.1, 52)?;
        assert!(f.stored()?.contains(&old));
        fs::write(&pack, &bytes)?;
        assert!(f.day(1010.2, 53)? >= 1);
        assert!(!f.stored()?.contains(&old));
        Ok(())
    }

    #[test]
    fn a_reader_on_another_device_never_sees_damage_while_packs_are_removed() -> Result<()> {
        if !fixture_child("a_reader_on_another_device_never_sees_damage_while_packs_are_removed")? {return Ok(());}
        let f = Fixture::new()?;
        f.put("Projects/B/kept.png", 7)?;
        f.day(1000.0, 1)?;
        let other = security::new_path(&f.base.join("other"))?;
        security::create_private(&other)?;
        let reader = Fixture::session(&f.base.join("other-state"), &other, &f.repo, &f.public)?;
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (removed, reads) = std::thread::scope(|scope| -> Result<(usize, usize)> {
            let (stop, reader) = (&stop, &reader);
            let reads = scope.spawn(move || -> Result<usize> {
                let mut reads = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match reader.read_packed_preview("Projects/B/kept.png") {
                        Ok(_) => reads += 1,
                        // The catalog itself moves with every edit.
                        Err(e) => {
                            let text = format!("{e:#}");
                            ensure!(
                                !["integrity", "corrupt", "authenticat", "mismatch"].iter().any(|w| text.contains(w)),
                                "reader saw damage: {text}"
                            );
                        }
                    }
                }
                Ok(reads)
            });
            let removed = (1..12u8).try_fold(0, |sum, i| anyhow::Ok(sum + f.day(1000.0 + 3.0 * f64::from(i), i)?));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok((removed?, reads.join().map_err(|_| anyhow::anyhow!("reader panicked"))??))
        })?;
        assert!(removed >= 5, "{removed} packs removed");
        assert!(reads > 0);
        assert_eq!(Fixture::shade(&reader, "Projects/B/kept.png")?, 7);
        Ok(())
    }
}
