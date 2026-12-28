// Detached future integration only. Included under cfg(all(test, windows)); no active caller,
// native Register, SetAsync, ACK or V1/V2 resource/schema modification.
// Requires F2's callback-scoped CurrentV4LayoutProof; its historical authenticated
// terminal import receipt is not a current Explorer publication receipt.
use anyhow::{ensure, Result};
use crate::local_managed_repository::CurrentV4LayoutProof;
use crate::large_file_streaming_chunk::{
    LargeScaleLimits, PhysicalMemberRole, WireGroupDescriptorV4, WireSplitOutcome,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrimarySplit {
    pub(crate) parts: u32,
    pub(crate) wire_bytes: u64,
}

pub(crate) fn fresh_first_generation(generation:u64, previous_catalog:Option<&str>,previous_baseline:Option<&str>)->bool{
    generation==1&&previous_catalog.is_none()&&previous_baseline.is_none()
}

pub(crate) fn primary_split(group: &WireGroupDescriptorV4) -> Result<Option<PrimarySplit>> {
    // Sidecar splitting and one-part wrappers never establish ID7.
    let count = match group.outcome {
        WireSplitOutcome::Split { data_parts } => data_parts,
        WireSplitOutcome::PassThrough | WireSplitOutcome::OnePartWrapper => return Ok(None),
    };
    ensure!(count >= 2 && count <= LargeScaleLimits::standard_large().max_data_parts,
        "V4 primary split count");
    let mut parts: Vec<_> = group.members.iter().filter(|m| m.role == PhysicalMemberRole::DataChunk).collect();
    ensure!(parts.len() == count as usize, "V4 primary split member count");
    parts.sort_unstable_by_key(|m| m.index);
    let mut extent = 0u64;
    for (i, part) in parts.iter().enumerate() {
        ensure!(part.index == Some(i as u32) && part.offset_in_wire == extent && part.bytes > 0,
            "V4 primary split geometry");
        extent = extent.checked_add(part.bytes).ok_or_else(|| anyhow::anyhow!("V4 primary split overflow"))?;
    }
    ensure!(extent == group.wire_bytes && group.members.iter().all(|m|
        matches!(m.role, PhysicalMemberRole::DataChunk | PhysicalMemberRole::CommitMarker)),
        "V4 primary split extent/roles");
    Ok(Some(PrimarySplit { parts: count, wire_bytes: extent }))
}

// No public constructor or serialization. This is a description, not a native
// grant. A future registration/publication caller must separately obtain live
// user policy, actual native held item and registration proofs, and matching
// durable intent/ACK. A newly authorized empty V3-schema registration root is a
// distinct operation; do not treat the existing populated workspace as fresh.
#[allow(dead_code)]
struct V4IssuerObservation<'proof, 'held> {
    proof: &'proof CurrentV4LayoutProof<'held>,
    primary: PrimarySplit,
}

// Future owner implements this from actual held current root/item, explicit
// policy and qualified seven-definition registration; no implementation here.
// In particular a current V1/V2 root cannot satisfy a V3-schema publisher gate.
#[allow(dead_code)]
trait CurrentV4ExplorerOwner {
    fn verify_current_included_item_and_policy(
        &self, proof: &CurrentV4LayoutProof<'_>,
    ) -> Result<()>;
}

// Must run inside the F2 owning callback, whose independent verification
// repeats current selection/source/catalog/physical members before and after.
// No ability to create an observation from a serialized receipt or caller
// supplied booleans. Current owner proof and native durable intent remain
// separate; this returns no badge, registration or ACK authority.
// The observer callback is read-only: a native mutation would need its own
// durable attempt and sticky uncertainty protocol, and must not run here.
#[allow(dead_code)]
fn with_v4_split_issuer_observation(
    proof: &CurrentV4LayoutProof<'_>,
    recheck_held: &dyn Fn() -> Result<()>,
    owner: &dyn CurrentV4ExplorerOwner,
    observe: impl FnOnce(&V4IssuerObservation<'_, '_>) -> Result<()>,
) -> Result<bool> {
    recheck_held()?;
    ensure!(fresh_first_generation(proof.generation(),proof.previous_catalog_seal_digest(),proof.previous_baseline_digest()),
        "fresh V4 issuer must not consume a successor proof");
    owner.verify_current_included_item_and_policy(proof)?;
    let row = proof.row();
    let manifest = proof.manifest();
    ensure!(manifest.version == 4 && row.proposal_id == manifest.proposal_id &&
        row.path == manifest.logical_name && row.logical_bytes == manifest.logical_bytes &&
        row.logical_digest == manifest.logical_blake3 && row.selection_revision != 0 &&
        !proof.source_file_id().is_empty() && !proof.workspace_file_id().is_empty() &&
        !proof.repository_file_id().is_empty() && !proof.profile_digest().is_empty() &&
        !proof.baseline_digest().is_empty() && !proof.catalog_seal_digest().is_empty() &&
        !proof.pending_digest().is_empty() && !row.terminal_receipt_digest.is_empty() &&
        !row.sealed_manifest_digest.is_empty() && !row.physical_census_digest.is_empty(),
        "V4 current authenticated layout association");
    let primary = primary_split(&manifest.data_group)?;
    ensure!(proof.actual_split() == primary.is_some(), "V4 primary split classification mismatch");
    let Some(primary) = primary else {
        // A nonsplit observation is not permission to clear a previously
        // published glyph: later same-item newer replacement/ACK is separate.
        recheck_held()?;
        owner.verify_current_included_item_and_policy(proof)?;
        return Ok(false);
    };
    ensure!(primary.parts == proof.data_parts() &&
        primary.wire_bytes == proof.data_wire_bytes(),
        "V4 actual primary split receipt mismatch");
    recheck_held()?;
    owner.verify_current_included_item_and_policy(proof)?;
    observe(&V4IssuerObservation { proof, primary })?;
    recheck_held()?;
    owner.verify_current_included_item_and_policy(proof)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::large_file_streaming_chunk::PhysicalMemberRecord;
    fn part(role: PhysicalMemberRole, index:u32, offset:u64, bytes:u64) -> PhysicalMemberRecord {
        PhysicalMemberRecord { relative_path:format!("p{index}"), role, index:Some(index),
            offset_in_wire:offset, bytes, blake3:String::new(), sha256:String::new(), win32_file_id:String::new() }
    }
    fn group(outcome:WireSplitOutcome,members:Vec<PhysicalMemberRecord>,wire_bytes:u64) -> WireGroupDescriptorV4 {
        WireGroupDescriptorV4 { wire_name:"fixture".into(), wire_bytes,wire_blake3:String::new(),
            wire_sha256:String::new(),wire_md5:String::new(),wire_sha1:String::new(),outcome,members }
    }
    #[test]
    fn v4_explorer_fresh_generation_rejects_successor_and_missing_history(){
        assert!(fresh_first_generation(1,None,None));
        assert!(!fresh_first_generation(2,Some("previous-catalog"),Some("previous-baseline")));
        assert!(!fresh_first_generation(2,None,None));
        assert!(!fresh_first_generation(1,Some("unexpected"),None));
        assert!(!fresh_first_generation(1,None,Some("unexpected")));
        assert!(!fresh_first_generation(0,None,None));
    }
    #[test]
    fn v4_explorer_primary_split_shape_is_not_registration_authority() {
        let a=part(PhysicalMemberRole::DataChunk,0,0,2);
        let b=part(PhysicalMemberRole::DataChunk,1,2,1);
        let split=group(WireSplitOutcome::Split{data_parts:2},vec![b.clone(),a.clone()],3);
        assert_eq!(primary_split(&split).unwrap(),Some(PrimarySplit{parts:2,wire_bytes:3}));
        let mut bad=split.clone();bad.members[0].offset_in_wire=1;assert!(primary_split(&bad).is_err());
        let mut bad=split.clone();bad.members[0].bytes=0;assert!(primary_split(&bad).is_err());
        let mut bad=split.clone();bad.members[0].role=PhysicalMemberRole::SidecarChunk;assert!(primary_split(&bad).is_err());
        let mut bad=split.clone();bad.outcome=WireSplitOutcome::Split{data_parts:1};assert!(primary_split(&bad).is_err());
        assert_eq!(primary_split(&group(WireSplitOutcome::OnePartWrapper,vec![a.clone()],2)).unwrap(),None);
        assert_eq!(primary_split(&group(WireSplitOutcome::PassThrough,vec![a,b],3)).unwrap(),None);
    }
}

#[cfg(test)]
#[path = "managed_streaming_catalog_v4_explorer_registration_intent.rs"]
mod registration_intent;
