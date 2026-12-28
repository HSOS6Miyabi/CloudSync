//! Private successor anchor and exact Data-record read dispatch. This module is
//! not mounted into the existing Catalog or sync CLI. A future catalog owner
//! must authenticate a versioned committed catalog, bind the live selected
//! path/root and implement the owner trait. No existing V1 anchor is redefined.
#[path="managed_packed_catalog_fresh.rs"] pub(super) mod fresh;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use crate::{immutable_pack::{self, Domain, Entry, PackInfo, PackStore, RecordCodec}, model::valid_path};

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().any(|b| b != b'0') && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn explicit_key<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u32>, D::Error> {
    Option::<u32>::deserialize(d)
}

/// Distinct anchor discriminator, including the *sealed* manifest observation.
/// The entire Entry and PackInfo are compared to that exact manifest, not a
/// current head lookup by logical ID. Explicit key mode is independently bound.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackedDataAnchorSuccessor {
    schema: u32,
    layout: PackedLayout,
    repo_id: String,
    proposal_id: String,
    origin_path: String,
    introduced_catalog_generation: u64,
    pack_manifest_generation: u64,
    sealed_manifest_digest: String,
    entry: Entry,
    pack: PackInfo,
    #[serde(deserialize_with="explicit_key")]
    key_version: Option<u32>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
enum PackedLayout { PackedData }

impl PackedDataAnchorSuccessor {
    /// Construct a candidate only. This does not prove catalog commit, publish
    /// an anchor or yield owner authority.
    pub(crate) fn candidate(repo_id: String, proposal_id: String, origin_path: String,
        introduced_catalog_generation: u64, pack_manifest_generation: u64,
        sealed_manifest_digest: String, entry: Entry, pack: PackInfo) -> Result<Self> {
        let key_version = entry.identity.key_version;
        let this = Self { schema: 2, layout: PackedLayout::PackedData, repo_id, proposal_id, origin_path,
            introduced_catalog_generation, pack_manifest_generation, sealed_manifest_digest, entry, pack, key_version };
        this.validate()?; Ok(this)
    }
    fn validate(&self) -> Result<()> {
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
pub(crate) struct SelectedPackedCatalogObservation {
    pub(crate) catalog_generation: u64,
    pub(crate) catalog_seal_digest: String,
    pub(crate) baseline_seal_digest: String,
    pub(crate) owner_incarnation: String,
    pub(crate) live_path: String,
    pub(crate) anchor: PackedDataAnchorSuccessor,
}
pub(crate) trait PackedCatalogReadOwner {
    fn current_selected(&self) -> Result<Option<SelectedPackedCatalogObservation>> { Ok(None) }
}

/// The initial dispatch is fresh-only, exact path (no rename/history fallback).
/// No bytes return until the independently obtained owner witness is still exact.
/// A valid pack manifest alone cannot confer catalog scope.
pub(crate) fn read_selected_packed_data(owner:&impl PackedCatalogReadOwner, store:&impl PackStore,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{allow_roots::Binding, immutable_pack::{Format, GroupMode, Manifest, PackBuilder, Placement},
        local_managed_repository::{Authority, LocalManagedRepository}, repository_key_codec::{self, KeySuite, PublicParameters}};
    use std::{cell::{Cell,RefCell},collections::BTreeMap,path::{Path,PathBuf}};
    fn h(b:&[u8])->String { blake3::hash(b).to_hex().to_string() }
    struct Grant { root:PathBuf, binding:Binding, repo:String }
    impl Authority for Grant {
        fn root(&self,b:&Binding,r:&str,p:&Path)->bool { b==&self.binding && r==self.repo && p==self.root }
        fn local_atomic(&self,p:&Path)->bool { p==self.root }
        fn all_packs(&self,b:&Binding)->bool { b==&self.binding }
        fn catalog(&self,b:&Binding)->bool { b==&self.binding }
    }
    struct ReadOnly<'a,S> { base:&'a S, ranges:RefCell<Vec<(u64,u64)>>, reads:Cell<usize> }
    impl<S:PackStore> PackStore for ReadOnly<'_,S> {
        fn permits(&self,b:&str,d:&str)->bool { self.base.permits(b,d) }
        fn permits_binding(&self,b:&str)->bool { self.base.permits_binding(b) }
        fn permits_selected_record_v1(&self,e:&Entry,p:&PackInfo)->bool { self.base.permits_selected_record_v1(e,p) }
        fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()> { anyhow::bail!("fixture read only") }
        fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>> { self.ranges.borrow_mut().push((o,n));self.base.read_range(p,o,n) }
        fn publish_manifest(&self,_:u64,_:&[u8])->Result<()> { anyhow::bail!("fixture read only") }
        fn read_manifest(&self,g:u64)->Result<Vec<u8>> { self.reads.set(self.reads.get()+1);self.base.read_manifest(g) }
    }
    struct Owner { observed:RefCell<Option<SelectedPackedCatalogObservation>>, calls:Cell<usize>, retire_after:Cell<Option<usize>> }
    impl PackedCatalogReadOwner for Owner {
        fn current_selected(&self)->Result<Option<SelectedPackedCatalogObservation>> {
            let n=self.calls.get()+1;self.calls.set(n);
            if self.retire_after.get().is_some_and(|limit|n>=limit){return Ok(None)}
            Ok(self.observed.borrow().clone())
        }
    }
    #[test]
    fn successor_anchor_dispatch_reads_one_exact_record_and_rejects_stale_owner_or_manifest()->Result<()> {
        let temp=tempfile::Builder::new().prefix("dot-packed-successor-").tempdir()?.keep();
        let stage=temp.join("stage");std::fs::create_dir(&stage)?;
        let root=temp.canonicalize()?.join("repository");
        let binding=Binding::new("local","packed-successor-fixture","owned-root").map_err(|_|anyhow::anyhow!("fixture binding"))?;
        let grant=Grant{root:root.clone(),binding:binding.clone(),repo:h(b"repo")};
        let codec=KeySuite::new("synthetic successor only",&PublicParameters{scheme:1,salt:[23;32],key_version:1},&binding)?;
        let repo=LocalManagedRepository::initialize(&root,binding.clone(),&grant.repo,&grant)?;
        let b=repository_key_codec::pack_binding(&binding)?;
        let make=|id:&str,bytes:&[u8]|immutable_pack::prepare_scoped(id.to_owned(),h(bytes),1,1,b.clone(),h(b"dir"),
            Placement{parent_id:h(b"parent"),temperature:1},Domain::Data,Format::Gzip,true,Some(1),bytes,&codec);
        let id=h(b"chosen");let payload=vec![b'A';4096];
        let (stages,entries)=PackBuilder::new(stage,immutable_pack::DEFAULT_DATA_TARGET)?.build(Domain::Data,
            &[make(&id,&payload)?,make(&h(b"neighbor"),b"neighbor")?],GroupMode::Directory,&codec)?;
        assert_eq!(stages.len(),1);assert_eq!(entries.len(),2);
        let empty=Manifest{generation:0,binding_id:b.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
        let manifest=immutable_pack::append_generation(&repo,&empty,&stages,entries,&codec)?;
        let e=manifest.entries.get(&format!("data:{id}")).unwrap().clone();
        let p=manifest.packs.get(&e.pack_id).unwrap().clone();
        assert_eq!(e.identity.format,Format::Gzip);
        let a=PackedDataAnchorSuccessor::candidate(grant.repo.clone(),h(b"proposal"),"Docs/chosen.bin".into(),1,1,h(&repo.read_manifest(1)?),e.clone(),p)?;
        let wire=serde_json::to_vec(&a)?;let a:PackedDataAnchorSuccessor=serde_json::from_slice(&wire)?;
        let selected=SelectedPackedCatalogObservation{catalog_generation:1,catalog_seal_digest:h(b"fixture catalog observation"),baseline_seal_digest:h(b"fixture baseline observation"),owner_incarnation:h(b"owner"),live_path:"Docs/chosen.bin".into(),anchor:a};
        let owner=Owner{observed:RefCell::new(Some(selected.clone())),calls:Cell::new(0),retire_after:Cell::new(None)};
        let read=ReadOnly{base:&repo,ranges:RefCell::new(Vec::new()),reads:Cell::new(0)};
        let run=||read_selected_packed_data(&owner,&read,&codec,&grant.repo,&b,1,"Docs/chosen.bin",&id);
        assert_eq!(run()?,payload);assert_eq!(*read.ranges.borrow(),vec![(e.offset,e.stored_len)]);assert_eq!(read.reads.get(),2);
        read.ranges.borrow_mut().clear();let mut bad=selected.clone();bad.anchor.sealed_manifest_digest=h(b"wrong sealed generation");*owner.observed.borrow_mut()=Some(bad);
        assert!(run().is_err());assert!(read.ranges.borrow().is_empty());
        let mut bad=selected.clone();bad.anchor.entry.stored_digest=h(b"wrong record");*owner.observed.borrow_mut()=Some(bad);
        assert!(run().is_err());assert!(read.ranges.borrow().is_empty());
        *owner.observed.borrow_mut()=Some(selected);owner.calls.set(0);owner.retire_after.set(Some(4));
        assert!(run().is_err());assert_eq!(*read.ranges.borrow(),vec![(e.offset,e.stored_len)]);
        Ok(())
    }
}
