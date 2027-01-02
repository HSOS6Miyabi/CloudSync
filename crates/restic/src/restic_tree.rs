//! Copy-on-write tree packs. Existing data blobs and unrelated subtrees remain
//! referenced by their immutable Restic IDs.
use super::{crypto, Store};
use anyhow::{ensure, Result};
use rustic_core::{repofile::Tree, TreeId};
use serde_json::{json, Value};

const TARGET_PACK:usize=4*1024*1024;
pub(super) struct TreeWriter<'a> {
    store:&'a Store,
    key:crypto::Key,
    compress:bool,
    algorithm:rustic_core::RepositoryHashAlgorithm,
    data:Vec<u8>,
    header:Vec<u8>,
    blobs:Vec<Value>,
    packs:Vec<Value>,
}
impl<'a> TreeWriter<'a> {
    pub(super) fn new(store:&'a Store,key:crypto::Key,version:u32,algorithm:rustic_core::RepositoryHashAlgorithm)->Self {
        Self{store,key,compress:version>=2,algorithm,data:Vec::new(),header:Vec::new(),blobs:Vec::new(),packs:Vec::new()}
    }
    #[cfg(test)]
    pub(super) fn add(&mut self,tree:&Tree)->Result<TreeId>{
        self.add_if_new(tree,None,None)
    }
    /// Serialize/hash the exact selected tree once, using the repository's
    /// immutable address algorithm both for reuse and any new publication.
    /// The bytes/ID never come from a caller-supplied digest.
    pub(super) fn add_if_new(&mut self,tree:&Tree,old:Option<TreeId>,new:Option<TreeId>)->Result<TreeId>{
        let (plain,id)=tree.serialize_for(self.algorithm)?;
        if Some(id)==old||Some(id)==new{return Ok(id)}
        let hash=id.to_hex().as_str().to_owned();
        let compressed=if self.compress&&plain.len()>=256 { Some(zstd::bulk::compress(&plain,3)?) } else {None};
        let compressed=compressed.filter(|bytes|bytes.len()+32<plain.len());
        let sealed=self.key.encrypt(compressed.as_deref().unwrap_or(&plain))?;
        if !self.data.is_empty()&&self.data.len()+sealed.len()>TARGET_PACK {self.flush()?;}
        let offset=u32::try_from(self.data.len())?;
        let length=u32::try_from(sealed.len())?;
        let mut index=json!({"id":hash,"type":"tree","offset":offset,"length":length});
        self.header.push(if compressed.is_some(){3}else{1});
        self.header.extend_from_slice(&length.to_le_bytes());
        if compressed.is_some() {
            let size=u32::try_from(plain.len())?;
            self.header.extend_from_slice(&size.to_le_bytes());
            index["uncompressed_length"]=json!(size);
        }
        self.header.extend_from_slice(&crypto::raw_id(&hash)?);
        self.data.extend_from_slice(&sealed);
        self.blobs.push(index);
        Ok(id)
    }
    fn flush(&mut self)->Result<()> {
        if self.data.is_empty(){return Ok(())}
        let header=self.key.encrypt(&self.header)?;
        self.data.extend_from_slice(&header);
        self.data.extend_from_slice(&u32::try_from(header.len())?.to_le_bytes());
        let id=crypto::object_hash(self.algorithm,&self.data);
        ensure!(self.data.len()<=u32::MAX as usize,"repository tree pack too large");
        self.store.put_bytes(&format!("data/{}/{}",&id[..2],id),&self.data)?;
        self.packs.push(json!({"id":id,"size":self.data.len(),"blobs":std::mem::take(&mut self.blobs)}));
        self.data.clear();self.header.clear();
        Ok(())
    }
    pub(super) fn finish(mut self)->Result<()> {
        self.flush()?;
        if !self.packs.is_empty() {
            let raw=serde_json::to_vec(&json!({"packs":self.packs}))?;
            let sealed=self.key.encrypt(&raw)?;
            self.store.put_bytes(&format!("index/{}",crypto::object_hash(self.algorithm,&sealed)),&sealed)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    use cloudsync_store::remote_store::Config;
    use crate::restic;
    use std::{collections::BTreeMap,fs};
    #[test]
    fn tree_packs_are_readable_by_the_repository_engine() {
        let temp=tempfile::tempdir().unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:BTreeMap::from([("root".into(),temp.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        restic::init(&config,"tree-pack-test").unwrap();
        let session=restic::Session::open(&config,"tree-pack-test",None).unwrap();
        let store=config.open().unwrap();
        let mut writer=TreeWriter::new(&store,crypto::Key::new(session.repo.key()).unwrap(),2,session.repo.repository_hash_algorithm());
        let tree=Tree{nodes:Vec::new()};
        let id=writer.add(&tree).unwrap();
        writer.finish().unwrap();
        let credentials=rustic_core::Credentials::Masterkey(session.repo.key());
        let repo=restic::repository(restic::backend(&config,store).unwrap(),None).unwrap().open(&credentials).unwrap().to_indexed().unwrap();
        assert!(repo.get_tree(&id).unwrap().nodes.is_empty());
        let data=temp.path().join("repo/data");
        assert!(fs::read_dir(data).unwrap().next().is_some());
    }
}
