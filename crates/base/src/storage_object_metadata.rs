//! Shared provider metadata for explicit, read-only qualification requests.
//! A positive observation is neither a durable history receipt nor permission
//! to mutate. In particular an eTag is not proof permanent deletion honors it.
use anyhow::{ensure,Result};

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct UnqualifiedStoredObjectMetadata {
    pub relative:String,
    /// Actual selected root within this connected provider authority.
    pub root_id:String,
    pub parent_id:String,
    pub object_id:String,
    /// Provider native generation, not content hash or timestamp.
    pub version:String,
    pub stored_bytes:u64,
    /// Actual strong transport validator, if available. No operation-specific
    /// CAS guarantee follows from this field alone.
    pub condition:Option<String>,
}
impl UnqualifiedStoredObjectMetadata {
    pub fn validate(&self)->Result<()> {
        let bounded=|v:&str,n|!v.is_empty()&&v.len()<=n&&!v.chars().any(char::is_control);
        ensure!(crate::model::valid_path(&self.relative)&&bounded(&self.root_id,1024)
            &&bounded(&self.parent_id,1024)&&bounded(&self.object_id,1024)
            &&self.object_id!=self.root_id&&self.object_id!=self.parent_id
            &&bounded(&self.version,2048)&&self.version.trim()!="*",
            "incomplete stored-object metadata observation");
        if let Some(tag)=&self.condition {
            ensure!(tag.len()>=3&&bounded(tag,2048)&&tag.starts_with('"')&&tag.ends_with('"')
                &&!tag[1..tag.len()-1].contains('"')&&tag.as_bytes().iter().all(u8::is_ascii_graphic),
                "stored-object conditional validator is not concrete and strong");
        }
        Ok(())
    }
}
/// A weak or provider-specific generation can still be observed as metadata,
/// but must not be used as a conditional validator.
#[inline]
pub fn strong_condition(tag:&str)->Option<String>{
    (tag.len()>=3&&tag.len()<=2048&&tag.starts_with('"')&&tag.ends_with('"')
        &&!tag[1..tag.len()-1].contains('"')&&tag.as_bytes().iter().all(u8::is_ascii_graphic))
        .then(||tag.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observed_metadata_is_not_wildcard_or_weak_condition(){
        let mut m=UnqualifiedStoredObjectMetadata{relative:".cloudsync-history/f.1.txt".into(),root_id:"r".into(),parent_id:"p".into(),object_id:"f".into(),version:"9".into(),stored_bytes:0,condition:strong_condition("\"exact\"")};
        assert!(m.validate().is_ok());
        for tag in ["*","W/\"weak\"","\"\"","\"bad\"\"","\"bad space\""]{assert!(strong_condition(tag).is_none());m.condition=Some(tag.into());assert!(m.validate().is_err());}
        m.condition=None;m.object_id=m.parent_id.clone();assert!(m.validate().is_err());
    }
}
