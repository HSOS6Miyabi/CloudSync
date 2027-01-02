//! Manual removal of packs that only superseded generations still name.
//! Nothing here runs by itself. Manifests and the head are never deleted, and
//! anything that is unknown, recent or inconsistent ends the run or is kept.
use super::*;
use opendal::options::DeleteOptions;
use std::time::SystemTime;

const BATCH: usize = 32;
const PARALLEL: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PackPruneReport {
    pub applied: bool,
    /// Whose clock measured the age of the generations.
    pub clock: &'static str,
    pub head_generation: u64,
    pub kept_generations: usize,
    pub superseded_generations: usize,
    pub stored_packs: usize,
    pub stored_bytes: u64,
    /// Potential old-generation estimate, NOT qualified physical deletion.
    pub potential_packs: usize,
    pub potential_bytes: u64,
    pub removable_packs: usize,
    pub removable_bytes: u64,
    /// Files that no kept generation has any version of. They cannot be
    /// restored once the packs are removed.
    pub lost_files: usize,
    /// Older versions of files that a kept generation still has.
    pub lost_versions: usize,
    /// Superseded manifests that could not be read. They may name further files,
    /// so nothing is removed while there are any.
    pub unreadable_superseded_generations: usize,
    pub removed_packs: usize,
    pub removed_bytes: u64,
    /// Why the removal stopped early. What was removed until then is counted.
    pub stopped: Option<String>,
    /// The destination lock could not be released after the run.
    pub lock_not_released: Option<String>,
}

const CLOCK_TOLERANCE: Duration = Duration::from_secs(3600);

/// The time a removal may use: the earlier of this computer's clock and the
/// storage's, which has to confirm it. A fast clock would end the grace period
/// of old generations too soon.
pub(crate) fn confirmed_time(local: SystemTime, storage: Result<SystemTime>) -> Result<SystemTime> {
    let storage = storage.context("the time of the storage is unknown; nothing was removed")?;
    let apart = local.duration_since(storage).unwrap_or_else(|e| e.duration());
    ensure!(
        apart <= CLOCK_TOLERANCE,
        "the clocks of this computer and the storage differ by {} minutes; nothing was removed",
        apart.as_secs() / 60
    );
    Ok(local.min(storage))
}

struct Stored {
    len: u64,
    etag: String,
    modified: Option<SystemTime>,
}

/// What the caller read from the head and still needs.
pub(crate) struct PruneScope<'a> {
    pub current: &'a CurrentPacks,
    /// Older generations from which the local catalog reads files.
    pub cited: &'a BTreeSet<String>,
    pub keep: Duration,
    pub now: SystemTime,
}

impl DirectS3DataPackSession {
    pub(crate) fn current_packs(&self, codec: &impl RecordCodec) -> Result<CurrentPacks> {
        let (head, wire) = self.observe_remote_head_readonly()?.context("remote Data pack head absent")?;
        ensure!(
            wire.reference_schema.is_none(),
            "this destination keeps history or a recycle bin inside its packs; which old packs they need is not analysed here"
        );
        let manifest = self.observe_manifest_readonly(&head.manifest, codec)?;
        Ok(CurrentPacks { head, manifest, pack_etags: wire.pack_etags })
    }

    /// Lists one folder. Any other kind of object there is not ours to judge.
    fn list_objects(&self, folder: &str) -> Result<Vec<(String, Stored)>> {
        let (op, runtime) = self.s3_parts()?;
        let prefix = format!("{}/{folder}/", self.build_scope(None)?.namespace()?);
        let entries = cloudsync_transfer_io::wait_on(runtime, op.list_options(&prefix, opendal::options::ListOptions {
            recursive: true,
            ..Default::default()
        }))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            let m = e.metadata();
            if !m.is_file() {
                continue;
            }
            let name = e.path().strip_prefix(&prefix).context("listing left its folder")?;
            out.push((name.to_owned(), Stored {
                len: m.content_length(),
                etag: m.etag().unwrap_or_default().to_owned(),
                modified: m.last_modified().map(SystemTime::from),
            }));
        }
        Ok(out)
    }

    /// Finds the packs that no kept generation names and, with `apply`, removes
    /// them. A generation is kept if it is the head, was replaced less than
    /// `keep` ago, or is cited. `check` is asked before every batch.
    pub(crate) fn prune(
        &self,
        scope: &PruneScope<'_>,
        codec: &impl RecordCodec,
        apply: bool,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<PackPruneReport> {
        if apply{cloudsync_formats::immutable_pack::require_pack_gc_authority(None)?;}
        ensure!(!self.v2_only, "v2 Pack cannot be pruned");
        ensure!(!self.active_intent_path().exists(), "an upload is unresolved; synchronize first");
        let PruneScope { current, cited, keep, now } = scope;
        let head = current.head.manifest.generation;
        let old_enough = |t: Option<SystemTime>| t.is_some_and(|t| now.duration_since(t).is_ok_and(|age| age >= *keep));

        let mut generations: BTreeMap<u64, Vec<(String, Stored)>> = BTreeMap::new();
        for (name, object) in self.list_objects("generations")? {
            let (number, digest) = name.split_once('/').context("unexpected object among the generations")?;
            ensure!(number.len() == 20 && valid_hex64(digest), "unexpected object among the generations");
            generations.entry(number.parse()?).or_default().push((digest.to_owned(), object));
        }
        // Generations are never deleted, so a gap means an incomplete listing.
        ensure!((1..=head).all(|g| generations.contains_key(&g)), "the bucket listing is incomplete: a generation is missing");
        ensure!(
            generations[&head].iter().any(|(digest, _)| *digest == current.head.manifest.digest),
            "the bucket listing is incomplete: the current manifest is missing"
        );
        let packs: BTreeMap<String, Stored> =
            self.list_objects("packs")?.into_iter().filter(|(id, _)| valid_hex64(id)).collect();

        let mut report = PackPruneReport {
            applied: apply,
            clock: if apply { "this computer, confirmed by the storage" } else { "this computer" },
            head_generation: head,
            stored_packs: packs.len(),
            stored_bytes: packs.values().map(|p| p.len).sum(),
            ..Default::default()
        };
        let load = |generation: u64, digest: &str, object: &Stored| {
            self.observe_manifest_readonly(
                &HistoricalSeal { generation, digest: digest.to_owned(), bytes: object.len, etag: object.etag.clone() },
                codec,
            )
        };
        let (mut used, mut files, mut versions) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut superseded = Vec::new();
        for (&generation, objects) in &generations {
            // The latest upload of the next number is the latest possible time
            // at which this generation was replaced.
            let replaced = generations.get(&(generation + 1)).and_then(|next| {
                next.iter().map(|(_, o)| o.modified).collect::<Option<Vec<_>>>()?.into_iter().max()
            });
            for (digest, object) in objects {
                if generation < head && !cited.contains(digest) && old_enough(replaced) {
                    superseded.push((generation, digest, object));
                    continue;
                }
                let manifest = load(generation, digest, object)
                    .with_context(|| format!("generation {generation} must be kept but cannot be verified"))?;
                for pack in manifest.packs.values() {
                    let needed = *digest == current.head.manifest.digest || cited.contains(digest);
                    match packs.get(&pack.id) {
                        Some(p) => ensure!(p.len == pack.len, "pack {} differs from generation {generation}", pack.id),
                        // Removed by an earlier run that kept less.
                        None if !needed && !self.pack_exists(&pack.id)? => {}
                        None => bail!("the bucket listing is incomplete: pack {} is missing", pack.id),
                    }
                    used.insert(pack.id.clone());
                }
                for e in manifest.entries.into_values().filter(|e| packs.contains_key(&e.pack_id)) {
                    versions.insert((e.identity.logical_id.clone(), e.identity.plain_digest));
                    files.insert(e.identity.logical_id);
                }
                report.kept_generations += 1;
            }
        }
        let removable: BTreeMap<&String, &Stored> = packs
            .iter()
            .filter(|(id, p)| !used.contains(*id) && old_enough(p.modified) && s3_preview_strong_etag(&p.etag))
            .collect();
        report.potential_packs = removable.len();
        report.potential_bytes = removable.values().map(|p| p.len).sum();
        // Legacy estimator cannot see authenticated history/trash/unknown refs,
        // nor prove irreversible provider deletion; eligible bytes stay zero.
        report.stopped = Some(cloudsync_formats::immutable_pack::PACK_GC_HOLD.into());
        report.superseded_generations = superseded.len();
        if !removable.is_empty() {
            let mut lost = BTreeSet::new();
            for (generation, digest, object) in superseded {
                match load(generation, digest, object) {
                    Ok(m) => lost.extend(
                        m.entries
                            .into_values()
                            .filter(|e| removable.contains_key(&e.pack_id))
                            .map(|e| (e.identity.logical_id, e.identity.plain_digest))
                            .filter(|v| !versions.contains(v)),
                    ),
                    Err(_) => report.unreadable_superseded_generations += 1,
                }
            }
            report.lost_versions = lost.iter().filter(|(id, _)| files.contains(id)).count();
            report.lost_files =
                lost.iter().filter(|(id, _)| !files.contains(id)).map(|(id, _)| id).collect::<BTreeSet<_>>().len();
        }
        if !apply {
            return Ok(report);
        }
        ensure!(
            report.unreadable_superseded_generations == 0,
            "{} superseded generations cannot be read, so the files that would be lost are unknown; nothing was removed",
            report.unreadable_superseded_generations
        );
        let removable: Vec<_> = removable.into_iter().collect();
        for batch in removable.chunks(BATCH) {
            let ready = check().and_then(|()| {
                let now = self.observe_remote_head_readonly()?.context("remote Data pack head absent")?.0;
                ensure!(now == current.head, "the head changed");
                Ok(())
            });
            let result = ready.and_then(|()| self.remove_packs(batch, &mut report));
            if let Err(e) = result {
                report.stopped = Some(format!("{e:#}"));
                break;
            }
        }
        Ok(report)
    }

    fn pack_exists(&self, id: &str) -> Result<bool> {
        let (op, runtime) = self.s3_parts()?;
        match cloudsync_transfer_io::wait_on(runtime, op.stat(&self.build_scope(None)?.pack_key(id)?)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Removes exactly the listed objects: same key, length and ETag, and the
    /// exact version where the bucket has versions. Without versions the delete
    /// is conditional on the ETag. A provider that ignores the condition leaves
    /// a moment between the comparison and the delete; nobody else may write
    /// then, because this run holds the destination lock.
    fn remove_packs(&self, batch: &[(&String, &Stored)], report: &mut PackPruneReport) -> Result<()> {
        // Lowest actual delete boundary. Never rely only on the CLI/route.
        cloudsync_formats::immutable_pack::require_pack_gc_authority(None)?;
        let (op, runtime) = self.s3_parts()?;
        let scope = self.build_scope(None)?;
        let jobs = batch.iter().map(|(id, p)| Ok((scope.pack_key(id)?, *p))).collect::<Result<Vec<_>>>()?;
        let results: Vec<Result<Option<u64>>> = cloudsync_transfer_io::wait_on(runtime, async {
            futures_util::stream::iter(jobs)
                .map(|(key, p)| async move {
                    let now = match op.stat(&key).await {
                        Ok(m) => m,
                        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                        Err(e) => return Err(e.into()),
                    };
                    ensure!(now.etag() == Some(p.etag.as_str()) && now.content_length() == p.len, "{key} changed");
                    let exact = match now.version() {
                        Some(v) => DeleteOptions { version: Some(v.to_owned()), ..Default::default() },
                        None => DeleteOptions { if_match: Some(p.etag.clone()), ..Default::default() },
                    };
                    op.delete_options(&key, exact).await?;
                    Ok(Some(p.len))
                })
                .buffer_unordered(PARALLEL)
                .collect()
                .await
        });
        let mut failed = None;
        for result in results {
            match result {
                Ok(Some(len)) => {
                    report.removed_packs += 1;
                    report.removed_bytes += len;
                }
                Ok(None) => {}
                Err(e) => failed = Some(e),
            }
        }
        failed.map_or(Ok(()), Err)
    }
}
