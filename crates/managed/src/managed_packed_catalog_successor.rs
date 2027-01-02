//! Private successor anchor and exact Data-record read dispatch. This module is
//! not mounted into the existing Catalog or sync CLI. A future catalog owner
//! must authenticate a versioned committed catalog, bind the live selected
//! path/root and implement the owner trait. No existing V1 anchor is redefined.
#[path="managed_packed_catalog_fresh.rs"] pub(super) mod fresh;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use crate::immutable_pack::{self, Domain, Entry, PackInfo, PackStore, RecordCodec};
use cloudsync_base::model::valid_path;






pub(crate) use cloudsync_formats::packed_catalog_read::{read_selected_packed_data, PackedCatalogReadOwner, PackedDataAnchorSuccessor, SelectedPackedCatalogObservation};
#[allow(unused_imports)] use cloudsync_formats::packed_catalog_read::{digest, explicit_key, PackedLayout};
#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::allow_roots::Binding;
    use crate::{immutable_pack::{Format, GroupMode, Manifest, PackBuilder, Placement},local_managed_repository::{Authority, LocalManagedRepository}};
    use cloudsync_formats::repository_key_codec::{self, KeySuite, PublicParameters};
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
