//! One data record of a pack, read only while an authenticated catalog still
//! selects exactly this record.
use crate::immutable_pack::{self, Domain, Entry, PackInfo, PackStore, RecordCodec};
use anyhow::{ensure, Context, Result};
use cloudsync_base::model::valid_path;
use serde::{Deserialize, Serialize};

pub fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().any(|b| b != b'0') && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn explicit_key<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u32>, D::Error> {
    Option::<u32>::deserialize(d)
}
/// Distinct anchor discriminator, including the *sealed* manifest observation.
/// The entire Entry and PackInfo are compared to that exact manifest, not a
/// current head lookup by logical ID. Explicit key mode is independently bound.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackedDataAnchorSuccessor {
    pub schema: u32,
    pub layout: PackedLayout,
    pub repo_id: String,
    pub proposal_id: String,
    pub origin_path: String,
    pub introduced_catalog_generation: u64,
    pub pack_manifest_generation: u64,
    pub sealed_manifest_digest: String,
    pub entry: Entry,
    pub pack: PackInfo,
    #[serde(deserialize_with="explicit_key")]
    pub key_version: Option<u32>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum PackedLayout { PackedData }
impl PackedDataAnchorSuccessor {
    /// Construct a candidate only. This does not prove catalog commit, publish
    /// an anchor or yield owner authority.
    pub fn candidate(repo_id: String, proposal_id: String, origin_path: String,
        introduced_catalog_generation: u64, pack_manifest_generation: u64,
        sealed_manifest_digest: String, entry: Entry, pack: PackInfo) -> Result<Self> {
        let key_version = entry.identity.key_version;
        let this = Self { schema: 2, layout: PackedLayout::PackedData, repo_id, proposal_id, origin_path,
            introduced_catalog_generation, pack_manifest_generation, sealed_manifest_digest, entry, pack, key_version };
        this.validate()?; Ok(this)
    }
    pub fn validate(&self) -> Result<()> {
        let e=&self.entry; let i=&e.identity; let p=&self.pack; let c=&p.class;
        ensure!(self.schema==2 && self.layout==PackedLayout::PackedData && valid_path(&self.origin_path) && self.origin_path.len()<=4096
            && self.introduced_catalog_generation>0 && self.pack_manifest_generation>0
            && [&self.repo_id,&self.proposal_id,&self.sealed_manifest_digest,&i.logical_id,&i.source_version,&i.binding_id,
                &i.directory_id,&e.placement.parent_id,&e.pack_id,&e.stored_digest,&i.plain_digest].into_iter().all(|s|digest(s)), "packed anchor identity invalid");
        ensure!(i.domain==Domain::Data && p.domain==Domain::Data && c.domain==Domain::Data && p.id==e.pack_id
            && c.binding_id==i.binding_id && c.directory_id.as_deref()==Some(i.directory_id.as_str()) && c.parent_id==e.placement.parent_id
            && c.policy_revision==i.policy_revision && c.encrypted==i.encrypted && c.key_version==i.key_version && c.temperature==e.placement.temperature
            && self.key_version==i.key_version && if i.encrypted {i.key_version.is_some_and(|v|v>0)}else{i.key_version.is_none()}, "packed anchor class/key mismatch");
        ensure!(i.logical_revision>0 && i.policy_revision>0 && i.plain_len<=immutable_pack::MAX_RECORD as u64
            && p.payload_len<=p.len && p.len<=32*1024*1024 && e.stored_len>0 && e.stored_len<=9*1024*1024
            && e.offset.checked_add(e.stored_len).is_some_and(|end|end<=p.payload_len), "packed anchor extent invalid"); Ok(())
    }
}
/// This observation must come from the independently authenticated current
/// catalog, not from a caller-provided anchor or its expected pack manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedPackedCatalogObservation {
    pub catalog_generation: u64,
    pub catalog_seal_digest: String,
    pub baseline_seal_digest: String,
    pub owner_incarnation: String,
    pub live_path: String,
    pub anchor: PackedDataAnchorSuccessor,
}
pub trait PackedCatalogReadOwner {
    fn current_selected(&self) -> Result<Option<SelectedPackedCatalogObservation>> { Ok(None) }
}
/// The initial dispatch is fresh-only, exact path (no rename/history fallback).
/// No bytes return until the independently obtained owner witness is still exact.
/// A valid pack manifest alone cannot confer catalog scope.
pub fn read_selected_packed_data(owner:&impl PackedCatalogReadOwner, store:&impl PackStore,
    codec:&impl RecordCodec, expected_repo:&str, expected_binding:&str, expected_generation:u64,
    expected_path:&str, expected_logical_id:&str) -> Result<Vec<u8>> {
    let observation=owner.current_selected()?.context("no authenticated packed catalog owner")?;
    let a=&observation.anchor; a.validate()?;
    ensure!(digest(&observation.catalog_seal_digest)&&digest(&observation.baseline_seal_digest)&&digest(&observation.owner_incarnation)
        && observation.catalog_generation==expected_generation && expected_generation>=a.introduced_catalog_generation
        && observation.live_path==expected_path && a.origin_path==expected_path && a.repo_id==expected_repo
        && a.entry.identity.binding_id==expected_binding && a.entry.identity.logical_id==expected_logical_id,
        "selected packed catalog scope changed");
    let fence=||->Result<()> { ensure!(owner.current_selected()?.as_ref()==Some(&observation),"packed catalog owner changed"); Ok(()) };
    immutable_pack::read_bound_data_record(store,expected_binding,a.pack_manifest_generation,&a.sealed_manifest_digest,
        &a.entry,&a.pack,codec,fence)
}
