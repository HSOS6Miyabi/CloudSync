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
            ensure!(is_strong_condition(tag),"stored-object conditional validator is not concrete and strong");
        }
        Ok(())
    }
}
/// A weak or provider-specific generation can still be observed as metadata,
/// but must not be used as a conditional validator.
#[inline]
pub fn strong_condition(tag:&str)->Option<String>{
    is_strong_condition(tag).then(||tag.to_owned())
}
#[inline]
pub fn is_strong_condition(tag:&str)->bool{
    tag.len()>=3&&tag.len()<=2048&&tag.starts_with('"')&&tag.ends_with('"')
        &&!tag[1..tag.len()-1].contains('"')&&tag.as_bytes().iter().all(u8::is_ascii_graphic)
}

/// A key-addressed namespace is not a hierarchy of native folder/file IDs.
/// Container and selected prefix identify the configured operator's address,
/// not the account, endpoint, immutable object identity, or ownership permit.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct UnqualifiedKeyObjectMetadata {
    pub container:String,
    /// Exact opaque operator root, including leading/trailing slash.
    pub selected_prefix:String,
    pub relative_key:String,
    pub stored_bytes:u64,
    /// Unreported and literal `null` are distinct observations. Neither is a
    /// positive immutable version ID. A named version is still not CAS proof.
    pub version_id:Option<String>,
    /// Exact provider ETag including its quotes, not a logical BLAKE3/SHA/MD5.
    pub etag:Option<String>,
}
impl UnqualifiedKeyObjectMetadata {
    pub fn validate_address(container:&str,prefix:&str,key:&str)->Result<()> {
        ensure!(!container.is_empty()&&container.len()<=1024&&!container.chars().any(char::is_control)
            &&!container.contains(['/', '\\', ':'])&&prefix.len()<=8192&&crate::model::valid_path(key),
            "invalid observed key namespace address");
        ensure!(prefix=="/"||prefix.strip_prefix('/').and_then(|v|v.strip_suffix('/')).is_some_and(crate::model::valid_path),
            "key namespace prefix is not canonical");Ok(())
    }
    #[inline]
    pub fn positive_version_id(&self)->Option<&str>{self.version_id.as_deref().filter(|v|*v!="null")}
    #[inline]
    pub fn condition(&self)->Option<&str>{self.etag.as_deref().filter(|tag|is_strong_condition(tag))}
    pub fn validate(&self)->Result<()> {
        Self::validate_address(&self.container,&self.selected_prefix,&self.relative_key)?;
        for value in [&self.version_id,&self.etag].into_iter().flatten(){
            ensure!(!value.is_empty()&&value.len()<=2048&&!value.chars().any(char::is_control),"invalid observed key version field");
        }
        ensure!(self.positive_version_id().is_some()||self.condition().is_some(),"exact key generation metadata unqualified");
        Ok(())
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum UnqualifiedStoredObjectObservation{
    Hierarchy(UnqualifiedStoredObjectMetadata),
    Keyed(UnqualifiedKeyObjectMetadata),
}
impl From<UnqualifiedStoredObjectMetadata> for UnqualifiedStoredObjectObservation{
    #[inline] fn from(v:UnqualifiedStoredObjectMetadata)->Self{Self::Hierarchy(v)}
}
impl From<UnqualifiedKeyObjectMetadata> for UnqualifiedStoredObjectObservation{
    #[inline] fn from(v:UnqualifiedKeyObjectMetadata)->Self{Self::Keyed(v)}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keyed_object_does_not_invent_native_ids_or_a_cas_version(){
        let mut m=UnqualifiedKeyObjectMetadata{container:"bucket".into(),selected_prefix:"/owned/".into(),relative_key:"files/item".into(),stored_bytes:12,version_id:Some("null".into()),etag:Some("\"multipart-3\"".into())};
        assert!(m.validate().is_ok());assert!(m.positive_version_id().is_none());assert_eq!(m.condition(),Some("\"multipart-3\""));
        m.etag=Some("W/\"weak\"".into());assert!(m.validate().is_err());
        m.version_id=Some("named-version".into());assert!(m.validate().is_ok());assert_eq!(m.condition(),None);
        m.relative_key="../foreign".into();assert!(m.validate().is_err());
        m.relative_key="files/item".into();m.selected_prefix="/owned//".into();assert!(m.validate().is_err());
    }
    #[test]
    fn observed_metadata_is_not_wildcard_or_weak_condition(){
        let mut m=UnqualifiedStoredObjectMetadata{relative:".cloudsync-history/f.1.txt".into(),root_id:"r".into(),parent_id:"p".into(),object_id:"f".into(),version:"9".into(),stored_bytes:0,condition:strong_condition("\"exact\"")};
        assert!(m.validate().is_ok());
        for tag in ["*","W/\"weak\"","\"\"","\"bad\"\"","\"bad space\""]{assert!(strong_condition(tag).is_none());m.condition=Some(tag.into());assert!(m.validate().is_err());}
        m.condition=None;m.object_id=m.parent_id.clone();assert!(m.validate().is_err());
    }
}
