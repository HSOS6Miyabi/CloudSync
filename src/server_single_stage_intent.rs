//! Common durable single-stage absent-create intent; platform actors qualify actual native identity.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Witness{pub(super) physical:String,pub(super) size:u64,pub(super) digest:String,pub(super) acl:String}
// Production candidate for a new, previously absent native Server file.
// This type is persisted inside Index's tagged Pending, not a side marker.
// The existing receipt+index transaction settles it after verified move.
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewCreateIntent{
    pub(super) version:u32,pub(super) upload_id:String,pub(super) target:String,pub(super) root:String,pub(super) root_id:String,
    pub(super) work_id:String,pub(super) parent_chain:Vec<(String,String)>,pub(super) source:Witness,
    // Legacy v2 pending records predate state DB ownership. Their absent
    // field has canonical old serialization; new writes always set Some.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub(super) source_owner:Option<super::server_upload_state::StageOwner>,
}
impl NewCreateIntent{
    pub(super) fn stage_name(&self)->String{format!("single-stage-v2-{}",self.upload_id)}
    pub(crate) fn validate_receipt(&self,m:&crate::index::Mutation)->Result<()>{
        ensure!(self.version==2&&crate::model::valid_hash(&m.id)&&self.upload_id==m.id&&self.target==m.path&&
            m.entry.kind=="file"&&m.entry.valid()&&self.source.size==m.entry.size&&self.source.digest==m.entry.hash&&
            !self.root.is_empty()&&!self.root_id.is_empty()&&!self.work_id.is_empty()&&!self.source.physical.is_empty()&&!self.source.acl.is_empty(),
            "invalid v2 create receipt binding");
        Ok(())
    }
    pub(super) fn upload_name(&self)->String{format!("upload-{}",self.upload_id)}
    pub(crate) fn validate(&self,p:&crate::index::Pending)->Result<()>{
        let m=p.mutation.as_ref().context("v2 creation mutation missing")?;
        ensure!(self.version==2&&crate::model::valid_hash(&self.upload_id)&&self.upload_id==m.id&&
            self.target==m.path&&self.target==p.apply.path&&self.stage_name()==p.apply.stage&&p.apply.backup.is_empty()&&
            !p.apply.old.exists()&&p.apply.new.kind=="file"&&p.apply.new==m.entry&&
            self.source.size==m.entry.size&&self.source.digest==m.entry.hash&&
            !self.root.is_empty()&&!self.root_id.is_empty()&&!self.work_id.is_empty()&&
            !self.parent_chain.is_empty()&&self.parent_chain.len()<=256&&!self.source.physical.is_empty()&&
            !self.source.acl.is_empty(),"invalid v2 absent-create binding");
        Ok(())
    }
}
