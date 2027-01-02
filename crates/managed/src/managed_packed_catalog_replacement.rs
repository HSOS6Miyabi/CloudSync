//! Explicit marker2 generation2 replacement transaction. Exactly one
//! changed existing record plus one reviewed unchanged same-folder sibling.
//! The sibling is relocated without changing its logical revision or stored
//! bytes. All other admitted records must remain exact; no delete, raw fallback,
//! generic full-catalog sync, automatic scheduler, replay, or native badge
//! is wired here. The foreground ordinary-wake route explicitly selects this pair.
use super::*;
const R_INTENT: &str = "packed-data-replacement-intent-v1";
const R_CATALOG: &str = "packed-data-replacement-catalog-v1";
const R_BASELINE: &str = "packed-data-replacement-baseline-v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplacementScope {
    pub(super) repo_id: String,
    pub(super) binding_id: String,
    pub(super) prior_catalog: String,
    pub(super) prior_baseline: String,
    pub(super) changed_id: String,
    pub(super) sibling_id: String,
}
pub(super) trait ReplacementOwner: FreshSourceOwner {
    fn current_replacement_scope(&self) -> Result<Option<ReplacementScope>> {
        Ok(None)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReplacementIntent {
    schema: u32,
    owner_incarnation: String,
    scope: ReplacementScope,
    proposal: String,
    prior_manifest_digest: String,
    sources: Vec<SourceWitness>,
    changed: Entry,
    sibling: Entry,
    pack: PackInfo,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReplacementBaseline {
    schema: u32,
    proposal: String,
    intent_digest: String,
    prior_baseline: String,
    catalog_digest: String,
    sources: Vec<SourceWitness>,
}
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}
pub(super) fn exact_sources(
    old: &[SourceWitness],
    now: &[SourceWitness],
    scope: &ReplacementScope,
) -> Result<()> {
    ensure!(
        old.len() == now.len()
            && (2..=32).contains(&now.len())
            && scope.changed_id != scope.sibling_id,
        "replacement selected census differs"
    );
    let mut ids = BTreeSet::new();
    let mut files = BTreeSet::new();
    for s in now {
        let prev = old
            .iter()
            .find(|p| p.logical_id == s.logical_id)
            .context("replacement new/unknown logical identity")?;
        ensure!(
            ids.insert(&s.logical_id)
                && files.insert(&s.physical_id)
                && s.physical_id == prev.physical_id
                && !s.physical_id.is_empty()
                && s.path == prev.path
                && valid_path(&s.path)
                && digest(&s.digest)
                && s.bytes <= immutable_pack::MAX_RECORD as u64,
            "replacement source identity or extent changed"
        );
        if s.logical_id == scope.changed_id {
            ensure!(
                s.digest != prev.digest,
                "replacement selected content did not change"
            );
        } else {
            ensure!(s == prev, "replacement unrelated/sibling source changed");
        }
    }
    ensure!(
        now.iter().any(|s| s.logical_id == scope.changed_id)
            && now.iter().any(|s| s.logical_id == scope.sibling_id),
        "replacement pair absent"
    );
    Ok(())
}
fn bind_pair(
    prior: &FreshCatalog,
    scope: &ReplacementScope,
    sources: &[SourceWitness],
    changed: &Entry,
    sibling: &Entry,
    pack: &PackInfo,
) -> Result<()> {
    let a = prior
        .anchors
        .get(&scope.changed_id)
        .context("replacement old anchor missing")?;
    let b = prior
        .anchors
        .get(&scope.sibling_id)
        .context("replacement old sibling missing")?;
    let source = sources
        .iter()
        .find(|s| s.logical_id == scope.changed_id)
        .context("replacement changed source absent")?;
    ensure!(
        parent(&a.origin_path) == parent(&b.origin_path)
            && a.pack.class == b.pack.class
            && pack.class == a.pack.class
            && changed.identity.logical_id == scope.changed_id
            && sibling.identity.logical_id == scope.sibling_id
            && changed.identity.plain_digest == source.digest
            && changed.identity.plain_len == source.bytes
            && changed.identity.source_version == source.digest
            && changed.identity.logical_revision
                == a.entry
                    .identity
                    .logical_revision
                    .checked_add(1)
                    .context("replacement revision overflow")?
            && changed.pack_id == pack.id
            && sibling.pack_id == pack.id
            && sibling.identity == b.entry.identity
            && sibling.stored_digest == b.entry.stored_digest
            && sibling.stored_len == b.entry.stored_len,
        "replacement pair/recipe/source differs"
    );
    PackedDataAnchorSuccessor::candidate(
        prior.repo_id.clone(),
        hash(b"replacement candidate only"),
        a.origin_path.clone(),
        2,
        2,
        hash(b"unpublished replacement marker"),
        changed.clone(),
        pack.clone(),
    )?;
    PackedDataAnchorSuccessor::candidate(
        prior.repo_id.clone(),
        hash(b"replacement candidate only"),
        b.origin_path.clone(),
        2,
        2,
        hash(b"unpublished replacement marker"),
        sibling.clone(),
        pack.clone(),
    )?;
    Ok(())
}
impl<A: Authority> FreshPackedCatalog<'_, A> {
    pub(super) fn replacement_intent_path(&self) -> PathBuf {
        self.base
            .root
            .join("proposals")
            .join("packed-replacement-intent-2")
    }
    pub(super) fn replacement_baseline_path(&self) -> PathBuf {
        self.base
            .root
            .join("proposals")
            .join("packed-replacement-baseline-2")
    }
    fn read_replacement_intent(&self) -> Result<(ReplacementIntent, String)> {
        self.guard()?;
        let wire = read_held(&self.replacement_intent_path())?;
        let i: ReplacementIntent = self.key.open(R_INTENT, "2", &wire)?;
        ensure!(
            i.schema == 1
                && i.owner_incarnation == self.incarnation
                && i.scope.repo_id == self.base.marker.repo_id
                && i.scope.binding_id == self.base.pack_binding()?
                && digest(&i.proposal)
                && digest(&i.prior_manifest_digest),
            "replacement intent identity"
        );
        Ok((i, hash(&wire)))
    }
    fn read_replacement_catalog(&self) -> Result<(FreshCatalog, String)> {
        self.guard()?;
        ensure!(
            self.base.latest_pack()? == 2 && repository::latest(&self.catalog_dir())? == 2,
            "replacement heads not current"
        );
        let (prior, ch, bh) = self.prior_for_next()?;
        let (old_ack, _) = self.baseline(&prior, &ch)?;
        let (i, ih) = self.read_replacement_intent()?;
        ensure!(
            i.scope.prior_catalog == ch && i.scope.prior_baseline == bh,
            "replacement prior receipts changed"
        );
        exact_sources(&old_ack.sources, &i.sources, &i.scope)?;
        bind_pair(
            &prior, &i.scope, &i.sources, &i.changed, &i.sibling, &i.pack,
        )?;
        let old_seal = hash(&read_held(&repository::gen(
            &self.base.root.join("pack-generations"),
            1,
        ))?);
        let new_seal = hash(&read_held(&repository::gen(
            &self.base.root.join("pack-generations"),
            2,
        ))?);
        ensure!(
            old_seal == i.prior_manifest_digest,
            "replacement old manifest seal changed"
        );
        let wire = read_held(&repository::gen(&self.catalog_dir(), 2))?;
        let cat: FreshCatalog = self.key.open(R_CATALOG, "2", &wire)?;
        ensure!(
            cat.schema == 2
                && cat.repo_id == prior.repo_id
                && cat.binding_id == prior.binding_id
                && cat.generation == 2
                && cat.proposal == i.proposal
                && cat.intent_digest == ih
                && cat.anchors.len() == prior.anchors.len(),
            "replacement catalog identity"
        );
        // Generation 2 is the catalog head, not a rewrite of all records.
        // Only the reviewed pair moves to generation-2 manifest anchors;
        // unrelated anchors keep their exact generation-1 seal and layout.
        for (id, a) in &prior.anchors {
            ensure!(
                a.pack_manifest_generation == 1 && a.sealed_manifest_digest == old_seal,
                "replacement historical anchor changed"
            );
            let current = cat
                .anchors
                .get(id)
                .context("replacement current anchor missing")?;
            let entry = if id == &i.scope.changed_id {
                Some(&i.changed)
            } else if id == &i.scope.sibling_id {
                Some(&i.sibling)
            } else {
                None
            };
            if let Some(e) = entry {
                current.validate()?;
                ensure!(
                    current.repo_id == prior.repo_id
                        && current.origin_path == a.origin_path
                        && current.proposal_id == i.proposal
                        && current.introduced_catalog_generation == 2
                        && current.pack_manifest_generation == 2
                        && current.sealed_manifest_digest == new_seal
                        && current.entry == *e
                        && current.pack == i.pack,
                    "replacement new anchor differs"
                );
            } else {
                ensure!(current == a, "replacement unrelated anchor changed");
            }
        }
        self.guard()?;
        ensure!(
            self.base.latest_pack()? == 2 && repository::latest(&self.catalog_dir())? == 2,
            "replacement heads changed during inspection"
        );
        Ok((cat, hash(&wire)))
    }
    pub(super) fn verify_replacement_scope(
        &self,
        scope: &ReplacementScope,
        sources: &[SourceWitness],
    ) -> Result<()> {
        let (i, _) = self.read_replacement_intent()?;
        let (cat, ch) = self.read_replacement_catalog()?;
        let (ack, _) = self.replacement_baseline(&cat, &ch)?;
        ensure!(
            &i.scope == scope
                && i.sources.as_slice() == sources
                && ack.sources.as_slice() == sources,
            "replacement reviewed scope differs"
        );
        Ok(())
    }
    pub(super) fn current_replacement_layout_anchors(
        &self,
        scope: &ReplacementScope,
        sources: &[SourceWitness],
    ) -> Result<Vec<PackedDataAnchorSuccessor>> {
        self.verify_replacement_scope(scope, sources)?;
        Ok(self
            .read_replacement_catalog()?
            .0
            .anchors
            .into_values()
            .collect())
    }
    fn replacement_baseline(
        &self,
        cat: &FreshCatalog,
        ch: &str,
    ) -> Result<(ReplacementBaseline, String)> {
        let wire = read_held(&self.replacement_baseline_path())?;
        let b: ReplacementBaseline = self.key.open(R_BASELINE, "2", &wire)?;
        let (i, ih) = self.read_replacement_intent()?;
        ensure!(
            b == (ReplacementBaseline {
                schema: 1,
                proposal: cat.proposal.clone(),
                intent_digest: ih,
                prior_baseline: i.scope.prior_baseline,
                catalog_digest: ch.to_owned(),
                sources: i.sources
            }),
            "replacement baseline differs"
        );
        Ok((b, hash(&wire)))
    }
    pub(super) fn inspect_replacement(&self) -> Result<FirstStatus> {
        self.guard()?;
        if absent(&self.replacement_intent_path()).is_ok() {
            ensure!(
                self.inspect_next()? == FirstStatus::Empty
                    && absent(&self.replacement_baseline_path()).is_ok(),
                "replacement state not pristine; no replay"
            );
            return Ok(FirstStatus::Empty);
        }
        let Ok((cat, ch)) = self.read_replacement_catalog() else {
            return Ok(FirstStatus::RetainedUnknown);
        };
        if self.replacement_baseline(&cat, &ch).is_err() {
            return Ok(FirstStatus::CatalogCommittedBaselineUnknown);
        }
        Ok(FirstStatus::VerifiedBaseline)
    }
    pub(super) fn replace_pair(
        &self,
        owner: &impl ReplacementOwner,
        codec: &impl RecordCodec,
        proposal: &str,
        stage: &immutable_pack::Stage,
        changed: Entry,
        sibling: Entry,
        execute: bool,
        #[cfg(test)] fault: u8,
    ) -> Result<FirstStatus> {
        ensure!(
            execute && digest(proposal) && self.inspect_replacement()? == FirstStatus::Empty,
            "replacement explicit pristine scope required"
        );
        let (prior, ch, bh) = self.prior_for_next()?;
        let (old_ack, _) = self.baseline(&prior, &ch)?;
        let scope = owner
            .current_replacement_scope()?
            .context("replacement owner absent")?;
        ensure!(
            scope.repo_id == prior.repo_id
                && scope.binding_id == prior.binding_id
                && scope.prior_catalog == ch
                && scope.prior_baseline == bh,
            "replacement reviewed prior state differs"
        );
        let sources = owner
            .current_sources()?
            .context("replacement current sources absent")?;
        exact_sources(&old_ack.sources, &sources, &scope)?;
        let pack = stage.info().clone();
        bind_pair(&prior, &scope, &sources, &changed, &sibling, &pack)?;
        let old_wire = self.base.read_manifest(1)?;
        let old_digest = hash(&old_wire);
        let old = immutable_pack::load_manifest(&self.base, &prior.binding_id, 1, codec)?;
        ensure!(
            old.entries.len() == prior.anchors.len() && old.tombstones.is_empty(),
            "replacement unknown prior manifest entries"
        );
        let fence = || -> Result<()> {
            self.guard()?;
            let (_, c, b) = self.prior_for_next()?;
            ensure!(
                c == ch
                    && b == bh
                    && owner.current_replacement_scope()?.as_ref() == Some(&scope)
                    && owner.current_sources()?.as_ref() == Some(&sources),
                "replacement owner drift"
            );
            for source in &sources {
                ensure!(
                    self.base.authority.object(
                        &self.base.marker.binding,
                        &source.logical_id,
                        &source.path
                    ),
                    "replacement source authority revoked"
                );
            }
            Ok(())
        };
        fence()?;
        for a in prior.anchors.values() {
            ensure!(
                a.sealed_manifest_digest == old_digest && a.pack_manifest_generation == 1,
                "replacement prior seal mismatch"
            );
            immutable_pack::read_bound_data_record(
                &self.base,
                &prior.binding_id,
                1,
                &old_digest,
                &a.entry,
                &a.pack,
                codec,
                || fence(),
            )?;
        }
        ensure!(
            owner.verify_source_content()?.as_ref() == Some(&sources),
            "replacement source changed before intent"
        );
        let intent = ReplacementIntent {
            schema: 1,
            owner_incarnation: self.incarnation.clone(),
            scope: scope.clone(),
            proposal: proposal.to_owned(),
            prior_manifest_digest: old_digest,
            sources: sources.clone(),
            changed: changed.clone(),
            sibling: sibling.clone(),
            pack: pack.clone(),
        };
        let intent_wire = self.key.seal(R_INTENT, "2", &intent)?;
        let result = (|| -> Result<FirstStatus> {
            write_once(&self.replacement_intent_path(), &intent_wire)?;
            #[cfg(test)]
            if fault == 1 {
                anyhow::bail!("fixture unknown after replacement intent write")
            }
            let (actual, ih) = self.read_replacement_intent()?;
            ensure!(
                actual == intent,
                "replacement durable intent readback differs"
            );
            fence()?;
            ensure!(
                owner.verify_source_content()?.as_ref() == Some(&sources),
                "replacement source changed before CAS"
            );
            let guarded = FencedPackStore {
                base: &self.base,
                fence: &fence,
            };
            let manifest = immutable_pack::replace_with_relocated_sibling(
                &guarded, &old, stage, &changed, &sibling, codec,
            )?;
            #[cfg(test)]
            if fault == 2 {
                anyhow::bail!("fixture unknown after replacement pack CAS")
            }
            fence()?;
            let sealed = self.base.read_manifest(2)?;
            let sd = hash(&sealed);
            ensure!(
                manifest.generation == 2
                    && immutable_pack::load_manifest(&self.base, &prior.binding_id, 2, codec)?
                        == manifest,
                "replacement manifest readback differs"
            );
            let mut anchors = prior.anchors.clone();
            for (id, e) in [(&scope.changed_id, &changed), (&scope.sibling_id, &sibling)] {
                let previous = prior
                    .anchors
                    .get(id)
                    .context("replacement prior anchor absent")?;
                let a = PackedDataAnchorSuccessor::candidate(
                    prior.repo_id.clone(),
                    proposal.to_owned(),
                    previous.origin_path.clone(),
                    2,
                    2,
                    sd.clone(),
                    e.clone(),
                    pack.clone(),
                )?;
                anchors.insert(id.clone(), a);
            }
            let cat = FreshCatalog {
                schema: 2,
                repo_id: prior.repo_id.clone(),
                binding_id: prior.binding_id.clone(),
                generation: 2,
                proposal: proposal.to_owned(),
                intent_digest: ih.clone(),
                anchors,
            };
            fence()?;
            ensure!(
                owner.verify_source_content()?.as_ref() == Some(&sources),
                "replacement source changed before catalog CAS"
            );
            let wire = self.key.seal(R_CATALOG, "2", &cat)?;
            repository::publish(&self.catalog_dir(), 1, &wire, CAP, || fence())?;
            let (actual, ch2) = self.read_replacement_catalog()?;
            ensure!(
                actual == cat && ch2 == hash(&wire),
                "replacement catalog readback differs"
            );
            for source in &sources {
                let a = actual
                    .anchors
                    .get(&source.logical_id)
                    .context("replacement current source absent")?;
                let got = immutable_pack::read_bound_data_record(
                    &self.base,
                    &prior.binding_id,
                    a.pack_manifest_generation,
                    &a.sealed_manifest_digest,
                    &a.entry,
                    &a.pack,
                    codec,
                    || fence(),
                )?;
                ensure!(
                    got.len() as u64 == source.bytes && hash(&got) == source.digest,
                    "replacement current readback differs"
                );
            }
            fence()?;
            ensure!(
                owner.verify_source_content()?.as_ref() == Some(&sources),
                "replacement source changed before baseline"
            );
            let ack = ReplacementBaseline {
                schema: 1,
                proposal: proposal.to_owned(),
                intent_digest: ih,
                prior_baseline: bh.clone(),
                catalog_digest: ch2.clone(),
                sources: sources.clone(),
            };
            write_once(
                &self.replacement_baseline_path(),
                &self.key.seal(R_BASELINE, "2", &ack)?,
            )?;
            ensure!(
                self.replacement_baseline(&actual, &ch2)?.0 == ack,
                "replacement baseline readback differs"
            );
            fence()?;
            Ok(FirstStatus::VerifiedBaseline)
        })();
        Ok(result.unwrap_or(FirstStatus::RetainedUnknown))
    }
}
pub(super) struct ReplacementSelected<'a, 'b, A: Authority> {
    pub(super) session: &'a FreshPackedCatalog<'b, A>,
    pub(super) path: String,
    pub(super) id: String,
}
impl<A: Authority> PackedCatalogReadOwner for ReplacementSelected<'_, '_, A> {
    fn current_selected(&self) -> Result<Option<SelectedPackedCatalogObservation>> {
        let s = self.session;
        let (cat, ch) = s.read_replacement_catalog()?;
        let (_, bh) = s.replacement_baseline(&cat, &ch)?;
        let a = cat
            .anchors
            .get(&self.id)
            .context("replacement selected absent")?;
        ensure!(
            a.origin_path == self.path
                && s.base
                    .authority
                    .object(&s.base.marker.binding, &self.id, &self.path),
            "replacement selected denied"
        );
        Ok(Some(SelectedPackedCatalogObservation {
            catalog_generation: 2,
            catalog_seal_digest: ch,
            baseline_seal_digest: bh,
            owner_incarnation: s.incarnation.clone(),
            live_path: self.path.clone(),
            anchor: a.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_formats::repository_key_codec::{KeySuite, PublicParameters};
    struct Grant {
        root: PathBuf,
        binding: Binding,
        repo: String,
    }
    impl Authority for Grant {
        fn root(&self, b: &Binding, r: &str, p: &Path) -> bool {
            b == &self.binding && r == self.repo && p == self.root
        }
        fn local_atomic(&self, p: &Path) -> bool {
            p == self.root
        }
        fn all_packs(&self, b: &Binding) -> bool {
            b == &self.binding
        }
        fn fresh_packed_data_catalog(&self, b: &Binding, r: &str, p: &Path) -> bool {
            self.root(b, r, p)
        }
        fn object(&self, b: &Binding, id: &str, path: &str) -> bool {
            b == &self.binding
                && (1..=3).any(|n| {
                    id == hash(format!("id-{n}").as_bytes()) && path == format!("Docs/{n}.bin")
                })
        }
    }
    struct Sources {
        files: std::cell::RefCell<Vec<(String, String, PathBuf, cli::ResidentSource)>>,
        scope: std::cell::RefCell<Option<ReplacementScope>>,
    }
    impl FreshSourceOwner for Sources {
        fn current_sources(&self) -> Result<Option<Vec<SourceWitness>>> {
            let mut rows = Vec::new();
            for (id, path, physical, f) in self.files.borrow_mut().iter_mut() {
                let file_id = security::locked_id(f)?;
                security::locked_path_matches(f, physical)?;
                let m = f.metadata()?;
                ensure!(
                    cli::resident(&m) && m.len() <= immutable_pack::MAX_RECORD as u64,
                    "replacement fixture source extent"
                );
                f.seek(SeekFrom::Start(0))?;
                let mut bytes = Vec::new();
                (&mut *f).take(m.len() + 1).read_to_end(&mut bytes)?;
                security::locked_path_matches(f, physical)?;
                ensure!(
                    security::locked_id(f)? == file_id
                        && cli::resident(&f.metadata()?)
                        && bytes.len() as u64 == m.len(),
                    "replacement fixture source changed"
                );
                rows.push(SourceWitness {
                    logical_id: id.clone(),
                    path: path.clone(),
                    physical_id: file_id,
                    bytes: m.len(),
                    digest: hash(&bytes),
                });
            }
            Ok(Some(rows))
        }
    }
    impl ReplacementOwner for Sources {
        fn current_replacement_scope(&self) -> Result<Option<ReplacementScope>> {
            Ok(self.scope.borrow().clone())
        }
    }
    fn held(root: &Path) -> Result<Sources> {
        let mut files = Vec::new();
        for n in 1u8..=3 {
            let p = root.join(format!("{n}.bin"));
            let f = cli::open_resident_source(&p)?;
            files.push((
                hash(format!("id-{n}").as_bytes()),
                format!("Docs/{n}.bin"),
                p,
                f,
            ));
        }
        Ok(Sources {
            files: std::cell::RefCell::new(files),
            scope: std::cell::RefCell::new(None),
        })
    }
    #[test]
    fn replacement_pair_keeps_unchanged_sibling_revision_and_old_history_or_holds_unknown(
    ) -> Result<()> {
        for fault in [0u8, 1, 2] {
            let owned = tempfile::Builder::new()
                .prefix("packed-replace-")
                .tempdir()?
                .keep()
                .canonicalize()?;
            let src = owned.join("src");
            security::create_private(&src)?;
            for n in 1u8..=3 {
                write_once(&src.join(format!("{n}.bin")), &vec![n; 8192])?;
            }
            let root = owned.join("repo");
            let binding = Binding::new("local", "packed-replacement-fixture", "owned-root")
                .map_err(|_| anyhow::anyhow!("fixture binding"))?;
            let grant = Grant {
                root: root.clone(),
                binding: binding.clone(),
                repo: hash(b"replace repo"),
            };
            let params = PublicParameters {
                scheme: 1,
                salt: [61; 32],
                key_version: 1,
            };
            let codec = KeySuite::new("synthetic replace", &params, &binding)?;
            let key = CatalogKey::new("synthetic replace", &params, &binding, &grant.repo)?;
            let s = FreshPackedCatalog::initialize(
                &root,
                binding.clone(),
                &grant.repo,
                &grant,
                &key,
                true,
            )?;
            let b = s.base.pack_binding()?;
            let make = |n: u8, bytes: &[u8], rev: u64| {
                immutable_pack::prepare_scoped(
                    hash(format!("id-{n}").as_bytes()),
                    hash(bytes),
                    rev,
                    1,
                    b.clone(),
                    hash(b"dir"),
                    Placement {
                        parent_id: hash(b"parent"),
                        temperature: 1,
                    },
                    Domain::Data,
                    Format::Gzip,
                    true,
                    Some(1),
                    bytes,
                    &codec,
                )
            };
            let builder =
                PackBuilder::new(root.join("stage"), immutable_pack::DEFAULT_DATA_TARGET)?;
            let old_sources = held(&src)?;
            let (stages, entries) = builder.build(
                Domain::Data,
                &[
                    make(1, &vec![1; 8192], 1)?,
                    make(2, &vec![2; 8192], 1)?,
                    make(3, &vec![3; 8192], 1)?,
                ],
                GroupMode::Directory,
                &codec,
            )?;
            assert_eq!(
                s.attach_first(
                    &old_sources,
                    &codec,
                    &hash(b"first"),
                    &stages,
                    entries,
                    true,
                    0
                )?,
                FirstStatus::VerifiedBaseline
            );
            let (prior, ch, bh) = s.prior_for_next()?;
            let (old_ack, _) = s.baseline(&prior, &ch)?;
            drop(old_sources);
            let changed_path = src.join("1.bin");
            let physical = security::identity(&changed_path, false)?;
            let changed_bytes = vec![9u8; 8192];
            let mut f = fs::OpenOptions::new().write(true).open(&changed_path)?;
            f.write_all(&changed_bytes)?;
            f.sync_all()?;
            drop(f);
            assert_eq!(security::identity(&changed_path, false)?, physical);
            let sources = held(&src)?;
            let scope = ReplacementScope {
                repo_id: grant.repo.clone(),
                binding_id: b.clone(),
                prior_catalog: ch,
                prior_baseline: bh,
                changed_id: hash(b"id-1"),
                sibling_id: hash(b"id-2"),
            };
            let mut invented = sources.current_sources()?.unwrap();
            invented[2].digest = hash(b"unrelated changed");
            assert!(exact_sources(&old_ack.sources, &invented, &scope).is_err());
            let old_sibling = immutable_pack::copy_committed_live_record(
                &s.base,
                &b,
                1,
                &scope.sibling_id,
                Domain::Data,
                &codec,
            )?;
            let (stages, entries) = builder.build(
                Domain::Data,
                &[make(1, &changed_bytes, 2)?, old_sibling],
                GroupMode::Directory,
                &codec,
            )?;
            assert_eq!(stages.len(), 1);
            assert_eq!(entries.len(), 2);
            assert!(s
                .replace_pair(
                    &sources,
                    &codec,
                    &hash(b"replace"),
                    &stages[0],
                    entries[0].clone(),
                    entries[1].clone(),
                    true,
                    0
                )
                .is_err());
            assert_eq!(s.inspect_replacement()?, FirstStatus::Empty);
            *sources.scope.borrow_mut() = Some(scope.clone());
            let result = s.replace_pair(
                &sources,
                &codec,
                &hash(b"replace"),
                &stages[0],
                entries[0].clone(),
                entries[1].clone(),
                true,
                fault,
            )?;
            assert_eq!(
                result,
                if fault != 0 {
                    FirstStatus::RetainedUnknown
                } else {
                    FirstStatus::VerifiedBaseline
                }
            );
            assert!(s
                .replace_pair(
                    &sources,
                    &codec,
                    &hash(b"replace"),
                    &stages[0],
                    entries[0].clone(),
                    entries[1].clone(),
                    true,
                    0
                )
                .is_err());
            assert_eq!(s.inspect_next()?, FirstStatus::RetainedUnknown);
            drop(s);
            let s = FreshPackedCatalog::open(&root, binding, &grant.repo, &grant, &key)?;
            assert_eq!(s.base.latest_pack()?, if fault == 1 { 1 } else { 2 });
            let a = &prior.anchors[&scope.changed_id];
            assert_eq!(
                immutable_pack::read_bound_data_record(
                    &s.base,
                    &b,
                    1,
                    &a.sealed_manifest_digest,
                    &a.entry,
                    &a.pack,
                    &codec,
                    || Ok(())
                )?,
                vec![1; 8192]
            );
            if fault != 0 {
                assert_eq!(s.inspect_replacement()?, FirstStatus::RetainedUnknown);
                assert!(absent(&s.replacement_baseline_path()).is_ok());
                assert_eq!(repository::latest(&s.catalog_dir())?, 1);
            } else {
                assert_eq!(s.inspect_replacement()?, FirstStatus::VerifiedBaseline);
                let (cat, _) = s.read_replacement_catalog()?;
                let sibling = &cat.anchors[&scope.sibling_id];
                let old_sibling = &prior.anchors[&scope.sibling_id];
                assert_eq!(sibling.entry.identity, old_sibling.entry.identity);
                assert_eq!(sibling.entry.stored_digest, old_sibling.entry.stored_digest);
                assert_eq!(sibling.pack_manifest_generation, 2);
                assert_eq!(cat.anchors[&hash(b"id-3")], prior.anchors[&hash(b"id-3")]);
                for (n, expected, rev) in [(1u8, 9u8, 2u64), (2, 2, 1), (3, 3, 1)] {
                    let id = hash(format!("id-{n}").as_bytes());
                    let path = format!("Docs/{n}.bin");
                    let owner = ReplacementSelected {
                        session: &s,
                        path: path.clone(),
                        id: id.clone(),
                    };
                    let observed = owner.current_selected()?.unwrap();
                    assert_eq!(observed.anchor.entry.identity.logical_revision, rev);
                    let got = read_selected_packed_data(
                        &owner,
                        &s.base,
                        &codec,
                        &grant.repo,
                        &b,
                        2,
                        &path,
                        &id,
                    )?;
                    assert_eq!(got, vec![expected; 8192]);
                }
            }
        }
        Ok(())
    }
}
