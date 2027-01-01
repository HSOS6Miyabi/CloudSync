//! Names of one file version in a Restic repository. A placeholder stores a
//! `Reference` as its identity, so this stays below the repository client.
use crate::model;
use anyhow::{ensure,Result};
use serde::{Deserialize,Serialize};
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct FileVersion{pub path:String,pub snapshot:String,pub time:String,pub hostname:String,pub kind:String,pub size:u64,pub content_id:String,#[serde(default)]pub modified:u64}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct Reference{
    pub repository:String,pub snapshot:String,pub path:String,pub content_id:String,pub size:u64,
}
impl Reference{
    pub fn validate(&self)->Result<()>{
        ensure!(model::valid_hash(&self.repository)&&model::valid_hash(&self.snapshot)&&model::valid_hash(&self.content_id)&&valid_repository_path(&self.path),"invalid repository reference");
        Ok(())
    }
    pub fn from_version(repository:&str,v:&FileVersion)->Result<Self>{
        ensure!(v.kind=="file","not a file version");
        let r=Self{repository:repository.into(),snapshot:v.snapshot.clone(),path:v.path.clone(),content_id:v.content_id.clone(),size:v.size};
        r.validate()?;Ok(r)
    }
}
// Repository paths describe names in an immutable snapshot, not local
// workspace destinations. They can contain names reserved by Windows or
// CloudSync. Workspace projection validates the relative destination separately.
pub(crate) fn valid_repository_path(p:&str)->bool{
    !p.is_empty()&&p.len()<=8192&&!p.contains('\0')&&
        p.split('/').all(|part|!part.is_empty()&&part!="."&&part!="..")
}
