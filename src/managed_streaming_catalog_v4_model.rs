//! Additive V4 streaming-catalog wire/route contract. Not an active store,
//! registration, authorization, authentication or publication API.
//! A later owner must authenticate the catalog and independently observe
//! current committed P5 layout/physical receipts before using this shape.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use crate::{allow_roots::Binding, large_file_streaming_chunk::{ExternalChunkFormat, LargeScaleLimits, LargeSplitConfig, WireSplitOutcome}, model::valid_path};

#[cfg(windows)]
#[path = "managed_streaming_catalog_v4_held_members.rs"] mod held_members;
#[cfg(windows)]
pub(crate) use held_members::{with_observed_first_candidate,with_cold_verified_read,with_current_manifest_proof,ManifestGroupRef,with_current_manifest_proofs_batch};
const VERSION: u32 = 4;
const MAX_ROWS: usize = 8192;
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;
use wps365_sdk::transform::RcloneCrypt;
use crate::large_file_streaming_chunk::{
    CombinedTransformSpec, ExportOutcome, ExportReceipt, ImportReceipt, LogicalImportObservation,
    LargeChunkManifestCodecV4, LargeChunkManifestV4, LargeSplitMode,
    PhysicalMemberRecord, PhysicalMemberRole, WireGroupDescriptorV4,
};
use wps365_sdk::transform::CompressModeV2;
const DOMAIN: &str = "CS/local-streaming-catalog-v4/storage";
// An opaque V4 evidence digest excludes the all-zero sentinel. The format's
// other fixed-width external hashes have a different contract: hex_width
// checks spelling only, not whether the value can act as a witness.
fn digest(s: &str) -> bool {
    hex_width(s, 64) && s.bytes().any(|c| c != b'0')
}

// The legacy local-apply predicate remains authoritative for its own names.
// The initial root-only V4 scope is more conservative: every .cloudsync*
// root leaf is reserved, subsuming current managed work/state/stage/quarantine.
fn reserved_v4_path(path: &str) -> bool {
    crate::local_apply_contract::reserved(path)
        || path.to_ascii_lowercase().starts_with(".cloudsync")
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StreamingRouteV4 {
    #[default]
    Off,
    FreshLocalStreaming { split: LargeSplitConfig },
}
impl StreamingRouteV4 {
    pub(crate) fn explicit(&self) -> Result<&LargeSplitConfig> {
        let Self::FreshLocalStreaming { split } = self else {
            anyhow::bail!("explicit V4 streaming route required");
        };
        split.validate(LargeScaleLimits::standard_large())?;
        Ok(split)
    }
}

// Separate storage identity; the logical external wire leaf is never this ID.
pub(crate) fn storage_id(logical_id: &str, proposal_id: &str) -> String {
    blake3::hash(format!("{DOMAIN}/{logical_id}/{proposal_id}").as_bytes()).to_hex().to_string()
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct WireSummaryV4 {
    outcome: WireSplitOutcome,
    bytes: u64,
    digest: String,
    metadata_members: u32,
}
impl WireSummaryV4 {
    fn validate(&self, route: &StreamingRouteV4) -> Result<()> {
        let cfg = route.explicit()?; let (threshold, part) = (cfg.threshold_bytes, cfg.part_bytes);
        let limits = LargeScaleLimits::standard_large();
        ensure!(self.bytes <= limits.max_wire_bytes && digest(&self.digest), "V4 wire bounds");
        match self.outcome {
            WireSplitOutcome::PassThrough => ensure!(self.bytes <= threshold && self.metadata_members == 0,
                "V4 pass-through shape"),
            WireSplitOutcome::OnePartWrapper => ensure!(matches!(&cfg.format, ExternalChunkFormat::RcloneChunker { .. }) && self.bytes > 0 &&
                self.bytes <= crate::large_file_chunk::RCLONE_META_READ_MAX as u64 &&
                self.bytes <= threshold && self.metadata_members == 1, "V4 small wrapper shape"),
            WireSplitOutcome::Split { data_parts } => {
                ensure!(self.bytes > threshold && data_parts >= 2 &&
                    data_parts <= limits.max_data_parts &&
                    u64::from(data_parts) == 1 + (self.bytes - 1) / part, "V4 split extent");
                match &cfg.format {
                    ExternalChunkFormat::RcloneChunker { .. } => ensure!(self.metadata_members == 1, "V4 rclone marker extent"),
                    ExternalChunkFormat::OpenListFolder { store_hashes,checksum_marker,.. } => ensure!(self.metadata_members == if !*store_hashes { 0 } else if checksum_marker.is_some(){1}else{3}, "V4 OpenList marker extent"),
                }
            }
        }
        Ok(())
    }
}

// Only exact compact metadata and authenticated-manifest reference, not the
// potentially very large physical member list. Full P5 readback is a separate
// prerequisite before an authenticated committed catalog can be written.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StreamingLayoutV4 {
    proposal_id: String,
    storage_id: String,
    logical_bytes: u64,
    logical_digest: String,
    sealed_manifest_bytes: u64,
    sealed_manifest_digest: String,
    physical_census_digest: String,
    terminal_receipt_digest: String,
    data: WireSummaryV4,
    sidecar: Option<WireSummaryV4>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
enum EntryLayoutV4 { StreamingV4 { observed: StreamingLayoutV4 } }

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EntryV4 {
    logical_id: String,
    path: String,
    object_generation: u64,
    prior_catalog_generation: u64,
    committed_catalog_generation: u64,
    layout: EntryLayoutV4,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StreamingCatalogWireV4 {
    schema: u32,
    binding: Binding,
    repo_id: String,
    selection_revision: u64,
    route: StreamingRouteV4,
    generation: u64,
    // A sorted array, not a map whose duplicate JSON keys could collapse.
    entries: Vec<EntryV4>,
}
// Private first-row association, not authority to commit or publish.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirstRowV4 {
    pub(crate) selection_revision: u64,
    pub(crate) logical_id: String,
    pub(crate) path: String,
    pub(crate) proposal_id: String,
    pub(crate) storage_id: String,
    pub(crate) logical_bytes: u64,
    pub(crate) logical_digest: String,
    pub(crate) sealed_manifest_digest: String,
    pub(crate) physical_census_digest: String,
    pub(crate) terminal_receipt_digest: String,
}
impl StreamingCatalogWireV4 {
    pub(crate) fn first_row_scope(&self) -> Result<FirstRowV4> {
        self.validate(&self.route,&self.binding,&self.repo_id,self.selection_revision,1)?;
        let row = self.entries.first().context("V4 first row missing")?;
        let EntryLayoutV4::StreamingV4 { observed } = &row.layout;
        Ok(FirstRowV4 { selection_revision:self.selection_revision, logical_id:row.logical_id.clone(),
            path:row.path.clone(), proposal_id:observed.proposal_id.clone(), storage_id:observed.storage_id.clone(),
            logical_bytes:observed.logical_bytes,logical_digest:observed.logical_digest.clone(),
            sealed_manifest_digest:observed.sealed_manifest_digest.clone(), physical_census_digest:observed.physical_census_digest.clone(),
            terminal_receipt_digest:observed.terminal_receipt_digest.clone() })
    }
    pub(crate) fn fresh(
        route: StreamingRouteV4, binding: Binding, repo_id: String, selection_revision: u64,
    ) -> Result<Self> {
        route.explicit()?;
        ensure!(digest(&repo_id) && selection_revision > 0, "V4 scope identity");
        Ok(Self { schema: VERSION, binding, repo_id, selection_revision, route, generation: 0,
            entries: Vec::new() })
    }

    fn validate(&self, route: &StreamingRouteV4, binding: &Binding,
                repo_id: &str, selection_revision: u64, generation: u64) -> Result<()> {
        route.explicit()?;
        ensure!(self.schema == VERSION && &self.route == route && self.binding == *binding &&
            self.repo_id == repo_id && digest(repo_id) && self.selection_revision == selection_revision &&
            selection_revision > 0 && self.generation == generation &&
            self.entries.len() <= MAX_ROWS && self.entries.len() as u64 == generation,
            "V4 catalog context");
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut storage = BTreeSet::new();
        let mut proposals = BTreeSet::new();
        let mut generations = BTreeSet::new();
        let mut previous: Option<&str> = None;
        let limits = LargeScaleLimits::standard_large();
        for row in &self.entries {
            // Deliberately only the first fresh, root-level ASCII scope.
            ensure!(digest(&row.logical_id) && ids.insert(row.logical_id.as_str()) &&
                previous.is_none_or(|p| p < row.logical_id.as_str()) &&
                valid_path(&row.path) && row.path.is_ascii() && !row.path.contains('/') &&
                row.path.len() <= limits.max_name_bytes &&
                !reserved_v4_path(&row.path) && names.insert(row.path.to_ascii_lowercase()) &&
                row.object_generation == 1 &&
                row.prior_catalog_generation.checked_add(1) == Some(row.committed_catalog_generation) &&
                row.committed_catalog_generation <= generation && generations.insert(row.committed_catalog_generation), "V4 entry identity");
            previous = Some(&row.logical_id);
            let EntryLayoutV4::StreamingV4 { observed: a } = &row.layout;
            ensure!(digest(&a.proposal_id) && proposals.insert(a.proposal_id.as_str()) &&
                a.storage_id == storage_id(&row.logical_id, &a.proposal_id) &&
                storage.insert(a.storage_id.as_str()) &&
                a.logical_bytes <= limits.max_logical_bytes &&
                (1..=RcloneCrypt::encrypted_size(limits.max_manifest_bytes as u64)).contains(&a.sealed_manifest_bytes) &&
                [&a.logical_digest, &a.sealed_manifest_digest, &a.physical_census_digest,
                 &a.terminal_receipt_digest].into_iter().all(|d| digest(d)),
                "V4 layout identity or extent");
            a.data.validate(route)?;
            if let Some(sidecar) = &a.sidecar {
                ensure!(sidecar.bytes > 0 && sidecar.bytes <= RcloneCrypt::encrypted_size(limits.max_sidecar_bytes as u64),
                    "V4 sidecar scope");
                sidecar.validate(route)?;
            }
        }
        Ok(())
    }

    /// Canonical bounded *unsealed* bytes only. The actual catalog owner must
    /// apply a new domain-separated authentication scheme and atomic commit.
    pub(crate) fn canonical_wire(&self) -> Result<Vec<u8>> {
        self.validate(&self.route, &self.binding, &self.repo_id, self.selection_revision, self.generation)?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_CATALOG_BYTES, "V4 catalog byte limit");
        Ok(bytes)
    }

    /// Parsing and shape checks are not evidence of a valid authentication
    /// tag, current physical layout, or a committed generation.
    pub(crate) fn parse_wire_shape(
        bytes: &[u8], route: StreamingRouteV4, binding: &Binding, repo_id: &str,
        selection_revision: u64, generation: u64,
    ) -> Result<Self> {
        ensure!(bytes.len() <= MAX_CATALOG_BYTES, "V4 catalog byte limit");
        let value: Self = serde_json::from_slice(bytes).context("V4 catalog wire")?;
        value.validate(&route, binding, repo_id, selection_revision, generation)?;
        ensure!(value.canonical_wire()?.as_slice() == bytes, "V4 noncanonical catalog wire");
        Ok(value)
    }
}

// All receipt inputs are historical observation data. Equality of receipts and
// an authenticated manifest is not current filesystem authority: a future owner
// must obtain these from the same held root/attempt and requalify at commit.
fn committed_receipt(outcome: &ExportOutcome) -> Result<&ExportReceipt> {
    match outcome {
        ExportOutcome::Committed(receipt) => Ok(receipt),
        _ => anyhow::bail!("V4 requires committed P5 export observation"),
    }
}
fn hex_width(value: &str, width: usize) -> bool {
    value.len() == width && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn file_identity(value: &str) -> bool {
    // The volume can be zero; the 64-bit file identity cannot be the zero
    // sentinel. Keep this separate from evidence-digest validation.
    value.split_once(':').is_some_and(|(volume, file)| hex_width(volume, 8) && hex_width(file, 16)
        && file.bytes().any(|b| b != b'0'))
}
fn evidence_digest<T: Serialize>(label: &str, value: &T) -> Result<String> {
    let mut h = blake3::Hasher::new_derive_key(label);
    h.update(&serde_json::to_vec(value)?);
    Ok(h.finalize().to_hex().to_string())
}
fn group_summary(group: &WireGroupDescriptorV4, sidecar: bool, route: &StreamingRouteV4) -> Result<WireSummaryV4> {
    let cfg = route.explicit()?;
    let (role, count) = match group.outcome {
        WireSplitOutcome::PassThrough => (if sidecar { PhysicalMemberRole::SidecarPlain } else { PhysicalMemberRole::DataPlain }, 1),
        WireSplitOutcome::OnePartWrapper => (if sidecar { PhysicalMemberRole::SidecarChunk } else { PhysicalMemberRole::DataChunk }, 1),
        WireSplitOutcome::Split { data_parts } => (if sidecar { PhysicalMemberRole::SidecarChunk } else { PhysicalMemberRole::DataChunk }, data_parts),
    };
    let marker = if sidecar { PhysicalMemberRole::SidecarCommitMarker } else { PhysicalMemberRole::CommitMarker };
    let mut body: Vec<_> = group.members.iter().filter(|m| m.role == role).collect();
    let markers: Vec<_> = group.members.iter().filter(|m| m.role == marker).collect();
    ensure!(body.len() == count as usize && body.len() + markers.len() == group.members.len(), "P5 member roles/count");
    use crate::large_file_streaming_chunk::RcloneHashMode;
    let (md5, sha1) = match &cfg.format {
        _ if group.outcome == WireSplitOutcome::PassThrough => (false, false),
        ExternalChunkFormat::RcloneChunker { hash_mode, .. } =>
            (*hash_mode == RcloneHashMode::Md5, *hash_mode == RcloneHashMode::Sha1),
        ExternalChunkFormat::OpenListFolder { store_hashes,checksum_marker,.. } => (*store_hashes&&checksum_marker.is_none(),*store_hashes&&checksum_marker.is_none()),
    };
    ensure!(digest(&group.wire_blake3) && valid_path(&group.wire_name) && !group.wire_name.contains('/') &&
        (if md5 { hex_width(&group.wire_md5, 32) } else { group.wire_md5.is_empty() }) &&
        (if sha1 { hex_width(&group.wire_sha1, 40) } else { group.wire_sha1.is_empty() }),
        "P5 group name/hash shape");
    body.sort_unstable_by_key(|m| m.index);
    let mut extent = 0u64;
    for (i, part) in body.iter().enumerate() {
        let remaining = group.wire_bytes.checked_sub(extent).context("P5 excess part")?;
        let bytes = match group.outcome {
            WireSplitOutcome::Split { .. } => remaining.min(cfg.part_bytes),
            _ => remaining,
        };
        ensure!(part.index == Some(i as u32) && part.offset_in_wire == extent &&
            part.bytes == bytes, "P5 part index/offset/length");
        extent = extent.checked_add(bytes).context("P5 extent overflow")?;
    }
    ensure!(extent == group.wire_bytes &&
        markers.iter().all(|m| m.index.is_none() && m.offset_in_wire == extent && m.bytes > 0),
        "P5 marker/extent mismatch");
    let summary = WireSummaryV4 { outcome: group.outcome, bytes: group.wire_bytes,
        digest: group.wire_blake3.clone(), metadata_members: u32::try_from(markers.len())? };
    summary.validate(route)?;
    Ok(summary)
}
fn member_census<'a>(mut members: Vec<&'a PhysicalMemberRecord>) -> Result<Vec<&'a PhysicalMemberRecord>> {
    let limits = LargeScaleLimits::standard_large();
    ensure!(members.len() <= 2 * (limits.max_data_parts as usize + 3), "P5 member census bound");
    let (mut paths, mut identities) = (BTreeSet::new(), BTreeSet::new());
    for m in &members {
        ensure!(valid_path(&m.relative_path) && m.relative_path.len() <= 2 * limits.max_name_bytes + 1 &&
            paths.insert(m.relative_path.to_lowercase()) && file_identity(&m.win32_file_id) &&
            identities.insert(m.win32_file_id.as_str()) && digest(&m.blake3),
            "P5 invalid/duplicate physical member");
    }
    members.sort_unstable_by(|a,b| a.relative_path.cmp(&b.relative_path));
    Ok(members)
}
/// Compare an authenticated manifest against typed export and independent P5
/// import/readback observations; produce a compact candidate only (no row,
/// generation, cursor, authority, publication or baseline mutation).
fn project_p5_observations(route: &StreamingRouteV4, expected_binding: &Binding,
    expected_repo: &str, expected_path: &str, expected_logical_id: &str,
    expected_logical_bytes: u64, expected_logical_digest: &str, expected_transform: &CombinedTransformSpec,
    export: &ExportReceipt, manifest: &LargeChunkManifestV4, import: &ImportReceipt,
    sealed: &[u8]) -> Result<StreamingLayoutV4>
{
    let facts=LogicalImportObservation{
        logical_name:import.logical_name.clone(),logical_bytes:import.logical_bytes,logical_blake3:import.logical_blake3.clone(),
        actual_compress_mode:import.actual_compress_mode,data_wire_name:import.data_wire_name.clone(),
        data_wire_bytes:import.data_wire_bytes,data_wire_blake3:import.data_wire_blake3.clone(),
        data_parts_count:import.data_parts_count,marker_count:import.marker_count,sidecar_members_count:import.sidecar_members_count,
        physical_members_total:import.physical_members_total,physical_members:import.physical_members.clone(),telemetry:import.telemetry,
    };
    project_p5_observations_inner(route,expected_binding,expected_repo,expected_path,expected_logical_id,
        expected_logical_bytes,expected_logical_digest,expected_transform,export,manifest,&facts,
        Some(&import.output_win32_file_id),sealed)
}

fn project_p5_observations_inner(route: &StreamingRouteV4, expected_binding: &Binding,
    expected_repo: &str, expected_path: &str, expected_logical_id: &str,
    expected_logical_bytes: u64, expected_logical_digest: &str, expected_transform: &CombinedTransformSpec,
    export: &ExportReceipt, manifest: &LargeChunkManifestV4, import: &LogicalImportObservation, output_id: Option<&str>,
    sealed: &[u8]) -> Result<StreamingLayoutV4>
{
    let cfg = route.explicit()?;
    let limits = LargeScaleLimits::standard_large();
    ensure!(valid_path(expected_path) && expected_path.is_ascii() && !expected_path.contains('/') &&
        !reserved_v4_path(expected_path) && expected_path.len() <= limits.max_name_bytes &&
        digest(expected_logical_id) && digest(expected_repo) && digest(expected_logical_digest) &&
        expected_logical_bytes <= limits.max_logical_bytes, "P5 expected scope");
    ensure!(!export.auto_sync_registered && export.sealed_manifest_v4.as_deref() == Some(sealed) &&
        !sealed.is_empty() && sealed.len() as u64 <= RcloneCrypt::encrypted_size(limits.max_manifest_bytes as u64),
        "P5 sealed observation required");
    ensure!(manifest.version == VERSION && manifest.binding == *expected_binding && manifest.repo_id == expected_repo &&
        manifest.split_mode == LargeSplitMode::Explicit(cfg.clone()) && manifest.transform == *expected_transform &&
        digest(&manifest.proposal_id) && manifest.proposal_id == export.proposal_id &&
        manifest.logical_name == expected_path && manifest.logical_bytes == expected_logical_bytes &&
        manifest.logical_blake3 == expected_logical_digest && export.logical_name == manifest.logical_name &&
        export.logical_bytes == manifest.logical_bytes && export.logical_blake3 == manifest.logical_blake3 &&
        export.actual_compress_mode == manifest.actual_compress_mode &&
        export.data_group == manifest.data_group && export.sidecar_group == manifest.sidecar_group,
        "P5 authenticated export mismatch");
    ensure!(import.logical_name == manifest.logical_name && import.logical_bytes == manifest.logical_bytes &&
        import.logical_blake3 == manifest.logical_blake3 &&
        import.actual_compress_mode == manifest.actual_compress_mode &&
        import.data_wire_name == manifest.data_group.wire_name && import.data_wire_bytes == manifest.data_group.wire_bytes &&
        import.data_wire_blake3 == manifest.data_group.wire_blake3,
        "P5 decoded readback mismatch");
    let compressed = manifest.transform.compress != CompressModeV2::Off;
    ensure!(manifest.sidecar_group.is_some() == compressed && manifest.actual_compress_mode.is_some() == compressed,
        "P5 transform/sidecar shape");
    let ordinary_wire_name = if compressed {
        wps365_sdk::transform::rclone_compress_data_name(expected_path, expected_logical_bytes,
            manifest.actual_compress_mode.context("P5 actual compression mode absent")?)?
    } else { expected_path.to_owned() };
    let data_name = if manifest.transform.encrypt { format!("{ordinary_wire_name}.bin") } else { ordinary_wire_name };
    ensure!(manifest.data_group.wire_name == data_name, "P5 data wire name mismatch");
    if !compressed {
        let expected_wire = if manifest.transform.encrypt { RcloneCrypt::encrypted_size(expected_logical_bytes) } else { expected_logical_bytes };
        ensure!(manifest.data_group.wire_bytes == expected_wire, "P5 raw/crypt exact extent mismatch");
    }
    if let Some(group) = &manifest.sidecar_group {
        let expected_name = if manifest.transform.encrypt { format!("{expected_path}.json.bin") } else { format!("{expected_path}.json") };
        ensure!(group.wire_name == expected_name, "P5 sidecar wire name mismatch");
    }
    let data = group_summary(&manifest.data_group, false, route)?;
    let sidecar = manifest.sidecar_group.as_ref().map(|g| group_summary(g, true, route)).transpose()?;
    if let Some(s) = &sidecar {
        let max = if manifest.transform.encrypt { RcloneCrypt::encrypted_size(limits.max_sidecar_bytes as u64) } else { limits.max_sidecar_bytes as u64 };
        ensure!(s.bytes > 0 && s.bytes <= max, "P5 sidecar actual extent");
    }
    let expected_members = member_census(manifest.data_group.members.iter().chain(
        manifest.sidecar_group.iter().flat_map(|g| g.members.iter())).collect())?;
    let actual_members = member_census(import.physical_members.iter().collect())?;
    ensure!(expected_members == actual_members && export.physical_members_total == expected_members.len() &&
        import.physical_members_total == actual_members.len() && import.sidecar_members_count ==
        manifest.sidecar_group.as_ref().map_or(0, |g| g.members.len()) &&
        import.marker_count == data.metadata_members as usize &&
        import.data_parts_count == manifest.data_group.members.len() - import.marker_count &&
        output_id.is_none_or(|id| file_identity(id) && !actual_members.iter().any(|m| m.win32_file_id == id)),
        "P5 independent complete member census mismatch");
    let total = actual_members.iter().try_fold(0u64, |n, m| n.checked_add(m.bytes).context("P5 member sum overflow"))?;
    ensure!(total == export.physical_bytes_total, "P5 physical extent mismatch");
    let physical = evidence_digest("CS/V4 historical P5 member census v1", &actual_members)?;
    let seal_digest = blake3::hash(sealed).to_hex().to_string();
    // Telemetry, timing, source/output path and transfer retry statistics are
    // deliberately excluded from this deterministic semantic evidence digest.
    let terminal = if let Some(id)=output_id {
        evidence_digest("CS/V4 historical P5 export+import semantic evidence v1",
            &(manifest,&seal_digest,&physical,total,id))?
    } else {
        evidence_digest("CS/V4 P5 export+stream-verification semantic evidence v2",
            &(manifest,&seal_digest,&physical,total,&import.logical_blake3))?
    };
    Ok(StreamingLayoutV4 { proposal_id: manifest.proposal_id.clone(),
        storage_id: storage_id(expected_logical_id, &manifest.proposal_id),
        logical_bytes: manifest.logical_bytes, logical_digest: manifest.logical_blake3.clone(),
        sealed_manifest_bytes: sealed.len() as u64, sealed_manifest_digest: seal_digest,
        physical_census_digest: physical, terminal_receipt_digest: terminal, data, sidecar })
}
/// Only this wrapper opens/authenticates sealed P5 manifest bytes. Its result
/// is not a current observation lease; do not construct authoritative rows
/// from this helper without the separate held-root/selection/transaction gate.
fn candidate_from_p5_outcome(route: &StreamingRouteV4, binding: &Binding,
    repo_id: &str, path: &str, logical_id: &str, logical_bytes: u64, logical_digest: &str,
    transform: &CombinedTransformSpec, outcome: &ExportOutcome,
    independent_readback: &ImportReceipt, codec: &LargeChunkManifestCodecV4) -> Result<StreamingLayoutV4>
{
    let export = committed_receipt(outcome)?;
    let sealed = export.sealed_manifest_v4.as_deref().context("P5 committed receipt has no sealed manifest")?;
    let manifest = codec.open(sealed, LargeScaleLimits::standard_large())?;
    project_p5_observations(route, binding, repo_id, path, logical_id, logical_bytes, logical_digest,
        transform, export, &manifest, independent_readback, sealed)
}
/// This receipt is created only by an actual bounded import-to-sink pass.
/// Historical physical-output evidence remains in its original hash domain.
fn candidate_from_p5_verification(route:&StreamingRouteV4,binding:&Binding,repo_id:&str,path:&str,
    logical_id:&str,logical_bytes:u64,logical_digest:&str,transform:&CombinedTransformSpec,
    outcome:&ExportOutcome,observation:&LogicalImportObservation,codec:&LargeChunkManifestCodecV4)->Result<StreamingLayoutV4>{
    let export=committed_receipt(outcome)?;
    let sealed=export.sealed_manifest_v4.as_deref().context("P5 committed receipt has no sealed manifest")?;
    let manifest=codec.open(sealed,LargeScaleLimits::standard_large())?;
    project_p5_observations_inner(route,binding,repo_id,path,logical_id,logical_bytes,logical_digest,
        transform,export,&manifest,observation,None,sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> Binding { Binding::new("local", "fixture", "root").unwrap() }
    pub(super) fn route() -> StreamingRouteV4 {
        StreamingRouteV4::FreshLocalStreaming { split: LargeSplitConfig { format: ExternalChunkFormat::rclone_default(None), threshold_bytes: 4*1024*1024, part_bytes: 4*1024*1024 } }
    }
    pub(super) fn sample() -> StreamingCatalogWireV4 {
        let mut c = StreamingCatalogWireV4::fresh(route(), binding(), "a".repeat(64), 1).unwrap();
        c.generation=1;
        let logical_id="b".repeat(64);let proposal_id="c".repeat(64);
        c.entries.push(EntryV4{
            logical_id:logical_id.clone(),path:"sample.bin".into(),object_generation:1,
            prior_catalog_generation:0,committed_catalog_generation:1,
            layout:EntryLayoutV4::StreamingV4{observed:StreamingLayoutV4{
                storage_id:storage_id(&logical_id,&proposal_id),proposal_id,
                logical_bytes: 4*1024*1024+1,logical_digest:"d".repeat(64),
                sealed_manifest_bytes:256,sealed_manifest_digest:"e".repeat(64),
                physical_census_digest:"f".repeat(64),terminal_receipt_digest:"1".repeat(64),
                data:WireSummaryV4{
                    outcome:WireSplitOutcome::Split{data_parts:2},bytes:4*1024*1024+1,
                    digest:"2".repeat(64),metadata_members:1},sidecar:None
            }}
        });
        c
    }
    #[test]
    fn v4_evidence_digest_and_external_hex_shape_remain_distinct() {
        for width in [0, 8, 16, 32, 40, 63, 64, 65] {
            for c in ['0', '1', '9', 'a', 'f', 'A', 'F', 'g', ':', 'é'] {
                let value: String = std::iter::repeat_n(c,width).collect();
                let original = value.len() == 64 && value.bytes().any(|c| c != b'0')
                    && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
                assert_eq!(digest(&value), original, "{value}");
            }
        }
        assert!(hex_width(&"0".repeat(64),64));
        assert!(!digest(&"0".repeat(64)));
        assert!(digest(&format!("{}1", "0".repeat(63))));
        assert!(file_identity("00000000:0000000000000001"));
        assert!(!file_identity("00000001:0000000000000000"));
        assert!(!file_identity("00000001:000000000000000A"));
        assert!(!file_identity("00000001:0000000000000001:00"));
    }
    #[test]
    fn streaming_v4_wire_default_off_and_strict_scope() {
        assert_eq!(StreamingRouteV4::default(),StreamingRouteV4::Off);
        assert!(StreamingCatalogWireV4::fresh(StreamingRouteV4::Off,binding(),"a".repeat(64),1).is_err());
        let c=sample();let bytes=c.canonical_wire().unwrap();
        assert_eq!(StreamingCatalogWireV4::parse_wire_shape(&bytes,route(),&binding(),&"a".repeat(64),1,1).unwrap(),c);
        assert!(StreamingCatalogWireV4::parse_wire_shape(&bytes,route(),&binding(),&"a".repeat(64),2,1).is_err());
        assert!(StreamingCatalogWireV4::parse_wire_shape(&bytes,route(),&binding(),&"a".repeat(64),1,2).is_err());
        assert!(StreamingCatalogWireV4::parse_wire_shape(&bytes,StreamingRouteV4::Off,&binding(),&"a".repeat(64),1,1).is_err());
    }
    #[test]
    fn streaming_v4_wire_rejects_old_schema_alias_and_inexact_layout() {
        let mut c=sample();c.schema=3;assert!(c.canonical_wire().is_err());
        let mut c=sample();c.entries.push(c.entries[0].clone());c.generation=2;assert!(c.canonical_wire().is_err());
        let mut c=sample();c.entries[0].path=".CLOUDSYNC-managed-state".into();assert!(c.canonical_wire().is_err());
        let mut c=sample();c.generation=2;assert!(c.canonical_wire().is_err());
        let mut c=sample();let EntryLayoutV4::StreamingV4{observed}= &mut c.entries[0].layout;
        observed.storage_id="3".repeat(64);assert!(c.canonical_wire().is_err());
        let mut c=sample();let EntryLayoutV4::StreamingV4{observed}= &mut c.entries[0].layout;
        observed.data.outcome=WireSplitOutcome::Split{data_parts:3};assert!(c.canonical_wire().is_err());
        let c=sample();let mut bytes=c.canonical_wire().unwrap();bytes.push(b' ');
        assert!(StreamingCatalogWireV4::parse_wire_shape(&bytes,route(),&binding(),&"a".repeat(64),1,1).is_err());
    }

    #[test]
    fn streaming_v4_wire_rejects_missing_duplicate_and_impossible_metadata() {
        let c = sample();
        let bytes = c.canonical_wire().unwrap();
        let raw = String::from_utf8(bytes).unwrap();
        for malformed in [
            raw.replace("\"schema\":4", "\"schema\":4,\"schema\":4"),
            raw.replace(",\"sidecar\":null", ""),
            raw.replace("\"metadata_members\":1", "\"metadata_members\":1,\"metadata_members\":1"),
            raw.replace(",\"metadata_members\":1", ""),
            raw.replace("\"metadata_members\":1", "\"metadata_members\":2"),
            raw.replace("\"schema\":4", "\"schema\":4,\"unexpected\":false"),
        ] {
            assert_ne!(malformed, raw);
            assert!(StreamingCatalogWireV4::parse_wire_shape(malformed.as_bytes(),route(),&binding(),&"a".repeat(64),1,1).is_err());
        }
        let mut c = sample();
        let EntryLayoutV4::StreamingV4 { observed } = &mut c.entries[0].layout;
        observed.sealed_manifest_bytes = RcloneCrypt::encrypted_size(LargeScaleLimits::standard_large().max_manifest_bytes as u64) + 1;
        assert!(c.canonical_wire().is_err());
        let mut c = sample();
        let EntryLayoutV4::StreamingV4 { observed } = &mut c.entries[0].layout;
        observed.data.bytes = 0;
        observed.data.outcome = WireSplitOutcome::OnePartWrapper;
        assert!(c.canonical_wire().is_err());
        let mut c = sample();
        c.route = StreamingRouteV4::FreshLocalStreaming { split: LargeSplitConfig {
            format: ExternalChunkFormat::openlist_default(".part", true), threshold_bytes: 4*1024*1024, part_bytes: 4*1024*1024
        }};
        let EntryLayoutV4::StreamingV4 { observed } = &mut c.entries[0].layout;
        observed.data.metadata_members = 1;
        assert!(c.canonical_wire().is_ok());
        let EntryLayoutV4::StreamingV4 { observed } = &mut c.entries[0].layout;
        observed.data.metadata_members = 2;
        assert!(c.canonical_wire().is_err());
    }

    #[test]
    fn streaming_v4_wire_reserved_names_cover_legacy_root_scope() {
        let legacy_stage = format!(".CloudSync-LocalApply-Stage-{}.tmp", "a".repeat(64));
        let legacy_quarantine = format!(".cloudsync-localapply-quarantine-{}.tmp", "b".repeat(64));
        let managed_stage = format!(".CloudSync-Managed-Stage-{}.tmp", "c".repeat(64));
        let managed_quarantine = format!(".cloudsync-managed-quarantine-{}.tmp", "d".repeat(64));
        for path in [
            ".CloudSync-LocalApply-History-V2", legacy_stage.as_str(),
            legacy_quarantine.as_str(), ".CLOUDSYNC-WORK",
            ".cloudsync-managed-state", managed_stage.as_str(),
            managed_quarantine.as_str(), ".cloudsync-future-reserved",
        ] {
            let mut c = sample();
            c.entries[0].path = path.into();
            assert!(c.canonical_wire().is_err());
        }
        assert!(sample().canonical_wire().is_ok());
    }

    // Synthetic receipt comparison only: never call it physical proof.
    fn p5_sample() -> (ExportReceipt, LargeChunkManifestV4, ImportReceipt) {
        let part = 4*1024*1024u64;
        let member = |name: &str, role, index, offset, bytes, file| PhysicalMemberRecord {
            relative_path:name.into(),role,index,offset_in_wire:offset,bytes,
            blake3:"a".repeat(64),
            win32_file_id:format!("00000001:{file:016x}"),
        };
        let group=WireGroupDescriptorV4 {
            wire_name:"sample.bin".into(),wire_bytes:part+1,wire_blake3:"c".repeat(64),
            wire_md5:String::new(),wire_sha1:String::new(),
            outcome:WireSplitOutcome::Split{data_parts:2},members:vec![
                member("sample.bin.rclone_chunk.001",PhysicalMemberRole::DataChunk,Some(0),0,part,1u64),
                member("sample.bin.rclone_chunk.002",PhysicalMemberRole::DataChunk,Some(1),part,1,2u64),
                member("sample.bin",PhysicalMemberRole::CommitMarker,None,part+1,32,3u64),
            ]};
        let manifest=LargeChunkManifestV4 {
            version:4,seal_key_version:1,binding:binding(),repo_id:"a".repeat(64),
            proposal_id:"b".repeat(64),logical_name:"sample.bin".into(),logical_bytes:part+1,
            logical_blake3:"c".repeat(64),
            transform:CombinedTransformSpec::raw(),actual_compress_mode:None,
            split_mode:LargeSplitMode::Explicit(route().explicit().unwrap().clone()),
            data_group:group.clone(),sidecar_group:None,
        };
        let export=ExportReceipt {
            proposal_id:manifest.proposal_id.clone(),logical_name:manifest.logical_name.clone(),
            logical_bytes:part+1,logical_blake3:manifest.logical_blake3.clone(),
            actual_compress_mode:None,data_group:group.clone(),sidecar_group:None,
            physical_members_total:3,physical_bytes_total:part+33,reused_data_parts:0,reused_data_bytes:0,
            retransmitted_data_parts:2,retransmitted_data_bytes:part+1,sealed_manifest_v4:Some(vec![5;32]),
            auto_sync_registered:false,telemetry:Default::default(),
        };
        let import=ImportReceipt {
            output_path:"synthetic-observation-only".into(),output_win32_file_id:"00000001:0000000000000004".into(),
            logical_name:export.logical_name.clone(),logical_bytes:export.logical_bytes,
            logical_blake3:export.logical_blake3.clone(),
            actual_compress_mode:None,
            data_wire_name:group.wire_name.clone(),data_wire_bytes:group.wire_bytes,
            data_wire_blake3:group.wire_blake3.clone(),
            data_parts_count:2,marker_count:1,sidecar_members_count:0,physical_members_total:3,
            physical_members:group.members,telemetry:Default::default(),
        };
        (export,manifest,import)
    }
    #[test]
    fn streaming_v4_marker_digest_must_match_protocol() {
        use crate::large_file_streaming_chunk::RcloneHashMode;
        let mut split = route().explicit().unwrap().clone();
        let mut group = p5_sample().1.data_group;
        for mode in [RcloneHashMode::None, RcloneHashMode::Md5, RcloneHashMode::Sha1] {
            let ExternalChunkFormat::RcloneChunker { hash_mode, .. } = &mut split.format else { unreachable!() };
            *hash_mode = mode;
            let route = StreamingRouteV4::FreshLocalStreaming { split: split.clone() };
            group.wire_md5 = if mode == RcloneHashMode::Md5 { "e".repeat(32) } else { String::new() };
            group.wire_sha1 = if mode == RcloneHashMode::Sha1 { "f".repeat(40) } else { String::new() };
            assert!(group_summary(&group, false, &route).is_ok());
            group.wire_md5 = if group.wire_md5.is_empty() { "e".repeat(32) } else { String::new() };
            assert!(group_summary(&group, false, &route).is_err());
        }
    }
    #[test]
    fn streaming_v4_p5_projection_compares_typed_receipts_without_authority() {
        let (export,manifest,import)=p5_sample();
        let project = |e:&ExportReceipt,m:&LargeChunkManifestV4,i:&ImportReceipt|
            project_p5_observations(&route(),&binding(),&"a".repeat(64),"sample.bin",&"1".repeat(64),
                4*1024*1024+1,&"c".repeat(64),&CombinedTransformSpec::raw(),e,m,i,&[5;32]);
        let shape=project(&export,&manifest,&import).unwrap();
        assert_eq!(shape.data.metadata_members,1);
        let mut reordered=import.clone();reordered.physical_members.reverse();reordered.telemetry.elapsed_ms=999;
        assert_eq!(project(&export,&manifest,&reordered).unwrap(),shape);
        let mut bad=import.clone();bad.physical_members[1].win32_file_id=bad.physical_members[0].win32_file_id.clone();
        assert!(project(&export,&manifest,&bad).is_err());
        let mut bad=import.clone();bad.physical_members.pop();assert!(project(&export,&manifest,&bad).is_err());
        let mut bad=import.clone();bad.physical_members[0].offset_in_wire=1;assert!(project(&export,&manifest,&bad).is_err());
        let mut bad=import.clone();bad.physical_members[0].blake3="9".repeat(64);assert!(project(&export,&manifest,&bad).is_err());
        let mut bad=manifest.clone();bad.proposal_id="9".repeat(64);assert!(project(&export,&bad,&import).is_err());
        let mut bad=export.clone();bad.sealed_manifest_v4=None;assert!(project(&bad,&manifest,&import).is_err());
        assert!(committed_receipt(&ExportOutcome::SourceDriftedHold{reason:"synthetic".into()}).is_err());
        assert!(committed_receipt(&ExportOutcome::InterruptedPending{proposal_id:"b".repeat(64),
            journal_op_dir:"synthetic".into(),published_data_parts:1,total_data_parts:2,
            telemetry:Default::default()}).is_err());
    }
}

#[cfg(test)]
pub(crate) fn fixture_first_wire_v4() -> (StreamingCatalogWireV4, StreamingRouteV4, Binding, String) {
    let model=tests::sample(); (model.clone(),tests::route(),model.binding.clone(),model.repo_id.clone())
}
