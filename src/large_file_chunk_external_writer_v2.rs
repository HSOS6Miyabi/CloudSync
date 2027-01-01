//! Explicit fresh-only raw standard Local writer; no product caller or active
//! configuration. A retained intent/attempt is HOLD, never resume or cleanup.
use super::*;
use crate::{
    large_file_chunk as chunk,
    large_file_chunk_manifest_v2::ChunkManifestV2,
    large_file_chunk_prepare_v2::{PreparedChunkV2, PreparedMemberKeyV2, PreparedMemberKindV2},
};
use std::io::{Read, Seek, SeekFrom, Write};

#[derive(Default)]
pub(crate) enum FreshLocalPublicationV2 {
    #[default]
    Off,
    Explicit {
        profile_token: [u8; 32],
        root: PathBuf,
        root_id: String,
        journal: PathBuf,
        journal_id: String,
        max_bytes: u64,
        reserve_bytes: u64,
    },
    // Explicit fixed normal typed profile; still no production caller or
    // default activation. Physical Local 4MiB shape was independently tested.
    Explicit4MiB {
        profile_token: [u8; 32],
        root: PathBuf,
        root_id: String,
        journal: PathBuf,
        journal_id: String,
        max_bytes: u64,
        reserve_bytes: u64,
    },
}
impl FreshLocalPublicationV2 {
    pub(crate) fn part_profile(&self) -> Option<FreshLocalPartProfileV2> {
        match self {
            Self::Off => None,
            Self::Explicit { .. } => Some(FreshLocalPartProfileV2::Legacy64KiB),
            Self::Explicit4MiB { .. } => Some(FreshLocalPartProfileV2::Standard4MiB),
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FreshLocalOutcomeV2 {
    CommittedRaw {
        marker_id: String,
        wire_digest: String,
        wire_bytes: u64,
    },
    // A marker call may already have been attempted. Never retry or remove.
    UncertainAfterAttempt,
}
struct Held {
    path: PathBuf,
    file: File,
    id: String,
    bytes: u64,
    digest: String,
}
impl Held {
    fn check(&self, lease: &RootLease) -> Result<()> {
        lease.verify()?;
        security::private_file_locked(&self.file)?;
        security::locked_path_matches(&self.file, &self.path)?;
        ensure!(
            security::locked_id(&self.file)? == self.id
                && self.file.metadata()?.len() == self.bytes,
            "fresh member identity changed"
        );
        Ok(())
    }
    fn verify(&mut self, lease: &RootLease) -> Result<()> {
        self.check(lease)?;
        self.file.seek(SeekFrom::Start(0))?;
        read_exact_digest(
            &mut self.file,
            &mut std::io::sink(),
            self.bytes,
            &self.digest,
        )?;
        self.check(lease)
    }
    fn create(
        path: PathBuf,
        lease: &RootLease,
        reader: &mut impl Read,
        bytes: u64,
        digest: &str,
    ) -> Result<Self> {
        lease.verify()?;
        let file = security::open_move_locked(&path, true)?;
        security::private_file_locked(&file)?;
        security::locked_path_matches(&file, &path)?;
        let id = security::locked_id(&file)?;
        let mut h = Self {
            path,
            file,
            id,
            bytes,
            digest: digest.to_owned(),
        };
        read_exact_digest(reader, &mut h.file, bytes, digest)?;
        h.file.sync_all()?;
        h.verify(lease)?;
        Ok(h)
    }
    fn record(path: PathBuf, lease: &RootLease, value: serde_json::Value) -> Result<Self> {
        let bytes = serde_json::to_vec(&value)?;
        ensure!(bytes.len() <= 64 * 1024, "fresh journal record bound");
        let digest = blake3::hash(&bytes).to_hex().to_string();
        Self::create(
            path,
            lease,
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &digest,
        )
    }
}
fn read_exact_digest(
    reader: &mut impl Read,
    sink: &mut impl Write,
    size: u64,
    digest: &str,
) -> Result<()> {
    let mut h = blake3::Hasher::new();
    let mut left = size;
    let mut buf = [0u8; 65536];
    while left > 0 {
        let cap = left.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..cap])?;
        ensure!(n > 0, "fresh source short");
        sink.write_all(&buf[..n])?;
        h.update(&buf[..n]);
        left -= n as u64;
    }
    ensure!(
        reader.read(&mut buf[..1])? == 0 && h.finalize().to_hex().as_str() == digest,
        "fresh source extent/digest changed"
    );
    Ok(())
}
fn snapshot(
    prepared: &mut PreparedChunkV2<'_>,
    manifest: &ChunkManifestV2,
    sealed: &[u8],
) -> Result<()> {
    let (m, s) = prepared.manifest_snapshot()?;
    ensure!(
        &m == manifest && s == sealed,
        "fresh prepared authority changed"
    );
    Ok(())
}
fn shapes<'a>(
    parts: &'a [Held],
    request: &'a ExternalRootRequestV2,
) -> Vec<HeldExternalMemberShapeV2<'a>> {
    parts
        .iter()
        .zip(&request.expected_parts)
        .map(|(p, w)| HeldExternalMemberShapeV2 {
            name: &w.name,
            physical_id: &p.id,
            file: &p.file,
            verified_digest: &p.digest,
        })
        .collect()
}
fn current_after(
    shape: &QualifiedExternalRootShapeV2,
    observer: &impl ExternalRootObserverV2,
) -> Result<()> {
    let r = &shape.request;
    shape.lease.verify()?;
    ensure!(
        security::identity(&r.root, true)? == r.root_id,
        "fresh post root changed"
    );
    let o = observer
        .observe(r, ExternalFreshBoundaryV2::AfterMarker)
        .context("fresh post observation unknown")?;
    ensure!(
        o.request == *r
            && o.current_profile_token == r.profile_token
            && o.current_catalog_generation == r.expected_catalog_generation()
            && o.explicit_opt_in
            && o.external_fresh_create_authorized
            && o.dedicated_local
            && !o.replacement
            && !o.actual_standard_logical_absence,
        "fresh post root/route/observation changed"
    );
    Ok(())
}
fn reassemble(
    marker: &mut Held,
    marker_lease: &RootLease,
    parts: &mut [Held],
    shape: &QualifiedExternalRootShapeV2,
    manifest: &ChunkManifestV2,
    lim: ManifestLimitsV2,
) -> Result<()> {
    marker.verify(marker_lease)?;
    let mut metadata = Vec::new();
    marker.file.seek(SeekFrom::Start(0))?;
    (&mut marker.file)
        .take(chunk::RCLONE_META_READ_MAX as u64 + 1)
        .read_to_end(&mut metadata)?;
    ensure!(
        metadata.len() as u64 == marker.bytes,
        "fresh metadata extent"
    );
    for p in parts.iter_mut() {
        p.verify(&shape.lease)?;
    }
    let r = &shape.request;
    let mut members: Vec<_> = r
        .expected_parts
        .iter()
        .map(|p| chunk::Member {
            path: p.name.clone(),
            size: p.bytes,
            is_file: true,
        })
        .collect();
    members.push(chunk::Member {
        path: r.standard_wire_leaf.clone(),
        size: marker.bytes,
        is_file: true,
    });
    let plan = chunk::read_rclone(
        &r.standard_wire_leaf,
        r.part_bytes,
        &chunk::RcloneFormat::default(),
        &metadata,
        &members,
        chunk::Limits {
            max_object_bytes: lim.max_wire_object,
            max_part_bytes: lim.max_part,
            max_parts: lim.max_members as u32,
            max_name_bytes: lim.max_name_bytes,
        },
    )?;
    ensure!(
        plan == manifest.groups[0].plan(lim)?,
        "fresh actual standard plan differs"
    );
    let expected = *blake3::Hash::from_hex(&manifest.base.logical_digest)?.as_bytes();
    plan.verify_into(
        |name| {
            let h = if name == r.standard_wire_leaf {
                &mut *marker
            } else {
                let idx = r
                    .expected_parts
                    .iter()
                    .position(|p| p.name == name)
                    .context("fresh unknown member")?;
                &mut parts[idx]
            };
            h.file.seek(SeekFrom::Start(0))?;
            Ok(h.file.try_clone()?)
        },
        &mut std::io::sink(),
        expected,
    )?;
    marker.check(marker_lease)?;
    for p in parts {
        p.check(&shape.lease)?;
    }
    Ok(())
}
// Only this internal typed entry can source data. No arbitrary reader/path
// input and no published authority from a caller's asserted checksum.
pub(crate) fn publish_fresh_raw_v2(
    config: &FreshLocalPublicationV2,
    prepared: &mut PreparedChunkV2<'_>,
    codec: &ChunkManifestCodecV2,
    ctx: &ManifestContextV2,
    limits: ManifestLimitsV2,
    observer: &impl ExternalRootObserverV2,
) -> Result<FreshLocalOutcomeV2> {
    let part_profile = config.part_profile().context("fresh standard route off")?;
    let (profile_token, root, root_id, journal, journal_id, max_bytes, reserve_bytes) =
        match config {
            FreshLocalPublicationV2::Off => anyhow::bail!("fresh standard route off"),
            FreshLocalPublicationV2::Explicit {
                profile_token,
                root,
                root_id,
                journal,
                journal_id,
                max_bytes,
                reserve_bytes,
            } => (
                profile_token,
                root,
                root_id,
                journal,
                journal_id,
                max_bytes,
                reserve_bytes,
            ),
            FreshLocalPublicationV2::Explicit4MiB {
                profile_token,
                root,
                root_id,
                journal,
                journal_id,
                max_bytes,
                reserve_bytes,
            } => (
                profile_token,
                root,
                root_id,
                journal,
                journal_id,
                max_bytes,
                reserve_bytes,
            ),
        };
    let (manifest, sealed) = prepared.manifest_snapshot()?;
    ensure!(
        codec.open(&sealed, ctx, limits)? == manifest
            && !manifest.base.content_crypt
            && manifest.base.logical_size == manifest.base.data.size
            && manifest.base.logical_digest == manifest.base.data.id,
        "fresh raw-only logical identity"
    );
    let request = ExternalRootRequestV2::from_sealed_part_profile(
        codec,
        &sealed,
        ctx,
        limits,
        *profile_token,
        root,
        root_id,
        part_profile,
    )?;
    // Separate private sibling journal, explicitly bound identity, same local
    // volume, never placed in the standard raw namespace. No automatic create,
    // reuse, deletion or recovery of a prior operation.
    ensure!(
        root != journal
            && root.parent() == journal.parent()
            && root_id.split_once(':').map(|x| x.0) == journal_id.split_once(':').map(|x| x.0),
        "fresh private journal scope"
    );
    let j = RootLease::open(journal)?;
    ensure!(
        security::identity(journal, true)? == *journal_id
            && fs::read_dir(journal)?.next().is_none(),
        "fresh journal not empty/exact"
    );
    let shape = QualifiedExternalRootShapeV2::open_fresh(request, observer)?;
    let g = &manifest.groups[0];
    let marker_ref = &g.markers[0];
    // Conservative bounded journal cap (one intent, one attempt, one result).
    let quota = g
        .original
        .size
        .checked_add(marker_ref.bytes)
        .and_then(|x| x.checked_add(3 * 65536))
        .context("fresh quota overflow")?;
    ensure!(
        quota <= *max_bytes
            && fs2::available_space(root)?
                >= quota
                    .checked_add(*reserve_bytes)
                    .context("fresh reserve overflow")?,
        "fresh stage quota/free space"
    );
    let intent = Held::record(
        journal.join("intent-v2.json"),
        &j,
        serde_json::json!({"context":ctx,"profile_token":profile_token,"root_id":root_id,"journal_id":journal_id,"sealed_blake3":blake3::hash(&sealed).to_hex().to_string(),"members":g.parts,"marker":marker_ref,"part_profile":part_profile.part_bytes(),"raw_only":true}),
    )?;
    let mut parts = Vec::with_capacity(g.parts.len());
    for (i, p) in g.parts.iter().enumerate() {
        snapshot(prepared, &manifest, &sealed)?;
        shape.recheck(
            observer,
            ExternalFreshBoundaryV2::BeforePart,
            &shapes(&parts, &shape.request),
        )?;
        let mut reader = prepared.open_member(PreparedMemberKeyV2 {
            role: WireRoleV2::Data,
            kind: PreparedMemberKindV2::DataPart,
            index: i,
        })?;
        let ref_now = reader.reference()?;
        ensure!(
            ref_now.id == p.id && ref_now.size == p.bytes,
            "fresh source part binding"
        );
        parts.push(Held::create(
            root.join(&p.path),
            &shape.lease,
            &mut reader,
            p.bytes,
            &p.id,
        )?);
    }
    snapshot(prepared, &manifest, &sealed)?;
    shape.recheck(
        observer,
        ExternalFreshBoundaryV2::BeforeMarker,
        &shapes(&parts, &shape.request),
    )?;
    let mut reader = prepared.open_member(PreparedMemberKeyV2 {
        role: WireRoleV2::Data,
        kind: PreparedMemberKindV2::Marker,
        index: 0,
    })?;
    let ref_now = reader.reference()?;
    ensure!(
        ref_now.id == marker_ref.id && ref_now.size == marker_ref.bytes,
        "fresh source marker binding"
    );
    let mut marker = Held::create(
        journal.join("marker-stage-v2"),
        &j,
        &mut reader,
        marker_ref.bytes,
        &marker_ref.id,
    )?;
    drop(reader);
    prepared.verify_consumed()?;
    reassemble(&mut marker, &j, &mut parts, &shape, &manifest, limits)?;
    snapshot(prepared, &manifest, &sealed)?;
    shape.recheck(
        observer,
        ExternalFreshBoundaryV2::BeforeMarker,
        &shapes(&parts, &shape.request),
    )?;
    intent.check(&j)?;
    let attempt = Held::record(
        journal.join("attempt-v2.json"),
        &j,
        serde_json::json!({"intent_id":intent.id,"marker_id":marker.id,"marker_digest":marker.digest,"part_ids":parts.iter().map(|p|(&p.id,&p.digest)).collect::<Vec<_>>(),"attempt":1}),
    )?;
    // From this durable attempt onward, even a failed observation is HOLD;
    // never call rename a second time, and never undo a possibly visible file.
    let result = (|| -> Result<FreshLocalOutcomeV2> {
        snapshot(prepared, &manifest, &sealed)?;
        shape.recheck(
            observer,
            ExternalFreshBoundaryV2::BeforeMarker,
            &shapes(&parts, &shape.request),
        )?;
        marker.check(&j)?;
        attempt.check(&j)?;
        security::rename_locked(&marker.file, &root.join(&marker_ref.path))?;
        marker.path = root.join(&marker_ref.path);
        marker.verify(&shape.lease)?;
        ensure!(
            matches!(fs::symlink_metadata(journal.join("marker-stage-v2")),Err(e)if e.kind()==std::io::ErrorKind::NotFound),
            "fresh stage move uncertain"
        );
        current_after(&shape, observer)?;
        reassemble(
            &mut marker,
            &shape.lease,
            &mut parts,
            &shape,
            &manifest,
            limits,
        )?;
        let mut expected_names: BTreeSet<String> = shape
            .request
            .expected_parts
            .iter()
            .map(|p| p.name.clone())
            .collect();
        expected_names.insert(shape.request.standard_wire_leaf.clone());
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(root)? {
            ensure!(names.len() < MAX_MEMBERS, "fresh post census bound");
            names.insert(
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("fresh post nonportable member"))?,
            );
        }
        ensure!(names == expected_names, "fresh post census differs");
        snapshot(prepared, &manifest, &sealed)?;
        current_after(&shape, observer)?;
        marker.check(&shape.lease)?;
        for p in &parts {
            p.check(&shape.lease)?;
        }
        // Historical byte observation, not a durable grant or success receipt.
        // A later denial leaves this record nonauthoritative, never replay.
        let done = Held::record(
            journal.join("candidate-observation-v2.json"),
            &j,
            serde_json::json!({"attempt_id":attempt.id,"marker_id":marker.id,"wire_digest":manifest.base.logical_digest,"wire_bytes":manifest.base.logical_size,"catalog_attached":false,"historical_observation_only":true,"requires_current_requalification":true}),
        )?;
        done.check(&j)?;
        snapshot(prepared, &manifest, &sealed)?;
        current_after(&shape, observer)?;
        Ok(FreshLocalOutcomeV2::CommittedRaw {
            marker_id: marker.id.clone(),
            wire_digest: manifest.base.logical_digest.clone(),
            wire_bytes: manifest.base.logical_size,
        })
    })();
    Ok(result.unwrap_or(FreshLocalOutcomeV2::UncertainAfterAttempt))
}
